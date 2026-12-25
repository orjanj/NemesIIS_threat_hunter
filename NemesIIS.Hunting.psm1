#requires -Version 5.1
Set-StrictMode -Version Latest

function Import-NemesIndicators {
    param([Parameter(Mandatory)][string]$Path)
    $rows = @(Import-Csv -LiteralPath $Path -ErrorAction Stop)
    if ($rows.Count -eq 0) { throw 'The indicator register is empty.' }
    $seen = @{}
    foreach ($row in $rows) {
        foreach ($column in 'type', 'value', 'role', 'confidence', 'source_id', 'context') {
            if (-not $row.PSObject.Properties[$column] -or [string]::IsNullOrWhiteSpace($row.$column)) {
                throw "Missing indicator column/value: $column"
            }
        }
        if ($row.type -notin @('ipv4', 'ipv4_cidr', 'domain', 'url', 'sha256', 'sha1', 'ja4', 'filename', 'filepath', 'task', 'registry_value', 'marker', 'user_agent',
                'extension', 'mutex', 'directory_pattern', 'filename_pattern')) {
            throw "Unsupported indicator type: $($row.type)"
        }
        if ($row.type -eq 'sha256' -and $row.value -notmatch '^[a-fA-F0-9]{64}$') {
            throw "Invalid SHA-256: $($row.value)"
        }
        if ($row.type -eq 'sha1' -and $row.value -notmatch '^[a-fA-F0-9]{40}$') {
            throw "Invalid SHA-1: $($row.value)"
        }
        if ($row.type -eq 'ja4' -and $row.value -notmatch '^t13d[0-9]{6}_[0-9a-f]{12}_[0-9a-f]{12}$') {
            throw "Invalid JA4 fingerprint: $($row.value)"
        }
        if ($row.type -eq 'extension' -and $row.value -notmatch '^\.[a-zA-Z0-9_-]+$') {
            throw "Invalid file extension: $($row.value)"
        }
        if ($row.type -in @('directory_pattern', 'filename_pattern') -and
            ($row.value -notmatch '\*' -or $row.value -match '[?\[\]]')) {
            throw "Invalid indicator pattern: $($row.value)"
        }
        if ($row.type -eq 'directory_pattern' -and $row.value -notmatch '^[A-Za-z]:\\') {
            throw "Invalid directory pattern: $($row.value)"
        }
        if ($row.type -eq 'filename_pattern' -and $row.value -match '[/\\]') {
            throw "Invalid filename pattern: $($row.value)"
        }
        if ($row.type -eq 'ipv4') {
            $address = $null
            if ($row.value -notmatch '^\d{1,3}(\.\d{1,3}){3}$' -or
                -not [System.Net.IPAddress]::TryParse($row.value, [ref]$address) -or
                $address.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
                throw "Invalid IPv4: $($row.value)"
            }
        }
        if ($row.type -eq 'ipv4_cidr') {
            $parts = $row.value -split '/', 2
            $address = $null
            $prefix = 0
            if ($parts.Count -ne 2 -or
                $parts[0] -notmatch '^\d{1,3}(\.\d{1,3}){3}$' -or
                -not [System.Net.IPAddress]::TryParse($parts[0], [ref]$address) -or
                $address.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork -or
                -not [int]::TryParse($parts[1], [ref]$prefix) -or
                $prefix -lt 0 -or $prefix -gt 32) {
                throw "Invalid IPv4 CIDR: $($row.value)"
            }
        }
        if ($row.confidence -notin @('correlation', 'scanner', 'reported-malicious', 'legitimate-binary')) {
            throw "Invalid confidence: $($row.confidence)"
        }
        $key = "$($row.type):$($row.value)"
        if ($seen.ContainsKey($key)) { throw "Duplicate indicator: $key" }
        $seen[$key] = $true
    }
    return $rows
}

function ConvertFrom-NemesUrlEncoding {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)
    # Two passes cover common double encoding without unbounded expansion.
    for ($i = 0; $i -lt 2; $i++) {
        $decoded = [Uri]::UnescapeDataString($Text)
        if ($decoded -eq $Text) { break }
        $Text = $decoded
    }
    return $Text
}

$script:TextMatcherSource = $null
$script:TextMatchers = @()

function Get-NemesTextMatcher {
    param([object[]]$Indicators)
    if ([object]::ReferenceEquals($script:TextMatcherSource, $Indicators)) { return $script:TextMatchers }
    # One combined, compiled regex per pattern group keeps matching fast with hundreds of indicators.
    $groups = [ordered]@{}
    foreach ($ioc in $Indicators) {
        $escaped = [regex]::Escape($ioc.value)
        $group = $ioc.type
        $pattern = switch ($ioc.type) {
            'ipv4' { "(?<![0-9a-z_.])$escaped(?![0-9a-z_.])" }
            'domain' { "(?<![a-z0-9_.-])$escaped(?![a-z0-9_.-])" }
            'sha256' { "(?<![a-f0-9])$escaped(?![a-f0-9])" }
            'sha1' { "(?<![a-f0-9])$escaped(?![a-f0-9])" }
            'ja4' { "(?<![a-z0-9_])$escaped(?![a-z0-9_])" }
            'filename' { "(?<![a-z0-9_.-])$escaped(?![a-z0-9_.-])" }
            'filepath' { "(?<![a-z0-9_.\\-])$escaped(?![a-z0-9_.\\-])" }
            'extension' { "$escaped(?![a-z0-9_.-])" }
            'marker' {
                if ($ioc.role -eq 'generic-completion-marker') { $null }
                else { $escaped }
            }
            'mutex' { "(?<![a-z0-9_\\])$escaped(?![a-z0-9_\\])" }
            'user_agent' { $escaped }
            'url' {
                if ($ioc.role -eq 'staging-prefix') { $group = 'url-prefix'; $escaped }
                else { $escaped + '(?=$|[\s"''<>()\[\]{}])' }
            }
            default { $null }
        }
        if (-not $pattern) { continue }
        if (-not $groups.Contains($group)) {
            $groups[$group] = [pscustomobject]@{ Patterns = [System.Collections.Generic.List[object]]::new(); Lookup = @{} }
        }
        $groups[$group].Patterns.Add([pscustomobject]@{ Length = $ioc.value.Length; Pattern = $pattern })
        $key = $ioc.value.ToLowerInvariant()
        if (-not $groups[$group].Lookup.ContainsKey($key)) { $groups[$group].Lookup[$key] = [System.Collections.Generic.List[object]]::new() }
        $groups[$group].Lookup[$key].Add($ioc)
    }
    $options = [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor [System.Text.RegularExpressions.RegexOptions]::Compiled -bor
        [System.Text.RegularExpressions.RegexOptions]::CultureInvariant
    $matchers = foreach ($name in $groups.Keys) {
        # Longest values first, so a longer indicator wins over a shorter one at the same position.
        $alternatives = @($groups[$name].Patterns | Sort-Object Length -Descending | ForEach-Object { "(?:$($_.Pattern))" })
        [pscustomobject]@{ Regex = [regex]::new(($alternatives -join '|'), $options); Lookup = $groups[$name].Lookup }
    }
    $script:TextMatchers = @($matchers)
    $script:TextMatcherSource = $Indicators
    return $script:TextMatchers
}

function Find-NemesTextIndicator {
    param([AllowEmptyString()][string]$Text, [object[]]$Indicators)
    if ([string]::IsNullOrEmpty($Text) -or -not $Indicators) { return }
    $seen = @{}
    foreach ($matcher in @(Get-NemesTextMatcher $Indicators)) {
        foreach ($match in $matcher.Regex.Matches($Text)) {
            $key = $match.Value.ToLowerInvariant()
            if (-not $matcher.Lookup.ContainsKey($key)) { continue }
            foreach ($ioc in $matcher.Lookup[$key]) {
                $id = "$($ioc.type):$($ioc.value)"
                if (-not $seen.ContainsKey($id)) { $seen[$id] = $true; $ioc }
            }
        }
    }
}

function Test-NemesIpv4InCidr {
    param([AllowEmptyString()][string]$Address, [Parameter(Mandatory)][string]$Cidr)
    $ip = $null
    if (-not [System.Net.IPAddress]::TryParse($Address, [ref]$ip) -or
        $ip.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
        return $false
    }
    $parts = $Cidr -split '/', 2
    $network = $null
    $prefix = 0
    if ($parts.Count -ne 2 -or
        -not [System.Net.IPAddress]::TryParse($parts[0], [ref]$network) -or
        $network.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork -or
        -not [int]::TryParse($parts[1], [ref]$prefix) -or
        $prefix -lt 0 -or $prefix -gt 32) {
        return $false
    }
    $ipBytes = $ip.GetAddressBytes()
    $networkBytes = $network.GetAddressBytes()
    $fullBytes = [int][math]::Floor($prefix / 8)
    for ($i = 0; $i -lt $fullBytes; $i++) {
        if ($ipBytes[$i] -ne $networkBytes[$i]) { return $false }
    }
    $remainingBits = $prefix % 8
    if ($remainingBits -gt 0) {
        $mask = 0xff -shl (8 - $remainingBits)
        if (($ipBytes[$fullBytes] -band $mask) -ne ($networkBytes[$fullBytes] -band $mask)) { return $false }
    }
    return $true
}

function Test-NemesRequest {
    param([Parameter(Mandatory)][string]$Text)
    $normalized = ConvertFrom-NemesUrlEncoding $Text
    $traversal = $normalized -match '[/\\]\.{3,}[/\\]'
    $winsxs = $normalized -match '(?i)windows[/\\]winsxs[/\\].*default\.aspx'
    $aspnetWebAdmin = $normalized -match '(?i)aspnet_webadmin'
    $quote = $normalized -match '[\u201c\u201d\uff02]'
    $separator = $normalized -match '[\u2000-\u200a\u2028\u2029\u0085]'
    $vb = $normalized -match '(?i)(shared[\s_+]+sub[\s_+]+new|#\s*(if|const)|httpcontext\.current|wscript\.shell|reflection\.assembly|assembly\.load(file)?\b)'
    # Cookieless token such as /(X(A))/ followed by a '..' segment directly before '?' (stale query pointer).
    $cookielessXa = $normalized -match '(?i)/\(X\(XA\)\)/'
    $cookieless = $cookielessXa -or $normalized -match '(?i)/\([a-z]\([^)]*\)\)/'
    $staleQuery = $normalized -match '[/\\]\.\.\?'
    if ($cookielessXa -and $winsxs -and $aspnetWebAdmin -and $traversal) {
        'IIS-REQUEST-NCSC-COOKILESS-TRAVERSAL'
    }
    elseif ($winsxs -and $aspnetWebAdmin -and ($quote -or $separator)) {
        'IIS-REQUEST-ASPWEBADMIN-UNICODE'
    }
    elseif (($traversal -or $winsxs) -and (($quote -and $separator) -or $vb)) {
        'IIS-REQUEST-INJECTION'
    }
    elseif ($winsxs -or ($traversal -and ($quote -or $separator))) {
        'IIS-REQUEST-PIVOT'
    }
    elseif ($cookieless -and ($staleQuery -or $separator -or $quote -or $vb)) {
        'IIS-REQUEST-COOKIELESS'
    }
    # SOCRadar: webshell requests carry a password (p=) and a command such as c=whoami, c=host or c=mk,
    # and may target pages with the custom .q7x extension.
    elseif (($normalized -match '(?i)[?&]p=[^&]*' -and $normalized -match '(?i)[?&]c=(whoami|host|mk)(&|$)') -or
        $normalized -match '(?i)\.q7x(\?|$)') {
        'IIS-WEBSHELL-REQUEST'
    }
    if ($normalized -match '(?i)/ClientWebServic(?:/|\?|$)') {
        'IIS-CLIENTWEBSERVIC-PROBE'
    }
    if ($normalized -match '(?i)(^|[/\\])[^/?#]+\.aspz(?:[?#]|$)') {
        'IIS-ASPZ-EXTENSION-PROBE'
    }
}

function Test-NemesSentinelOneWebshellName {
    param([AllowEmptyString()][string]$Name)
    return $Name -match '(?i)^fm_[0-9a-f]+\.aspx$' -or
        $Name -match '(?i)^Core_v[0-9]+\.aspx$'
}

function Test-NemesWebshellFilename {
    param([AllowEmptyString()][string]$Name)
    return (Test-NemesSentinelOneWebshellName $Name) -or
        $Name -match '(?i)^_vti_[0-9a-f]{6}\.aspx$'
}

function Test-NemesTaskEvent {
    param([int]$EventId, [AllowEmptyString()][string]$TaskName, [AllowEmptyString()][string]$TaskContent)
    return $EventId -in @(4698, 4702) -and
        $TaskName -match '(?i)UpdateIntegrity' -and
        $TaskContent -match '(?i)datacheck\.js'
}

function Test-NemesReportedWormTask {
    param([int]$EventId, [AllowEmptyString()][string]$TaskName, [AllowEmptyString()][string]$TaskContent)
    if ($EventId -notin @(4698, 4702)) { return $false }
    return ($TaskName -match '(?i)(^|[\\/])WinDefendUpdate$' -and
            $TaskContent -match '(?i)C:\\Windows\\Temp\\heal\.bat(?![a-z0-9_.-])') -or
        ($TaskName -match '(?i)(^|[\\/])MyTaska$' -and
            $TaskContent -match '(?i)C:\\Windows\\Temp\\conhoz\.exe(?![a-z0-9_.-])')
}

function Test-NemesAutohuntTaskName {
    param([AllowEmptyString()][string]$TaskName)
    $name = $TaskName -replace '^.*[\\/]', ''
    return $name -in @('WinDefUpd', 'WinDefUpdBoot')
}

function Test-NemesReportedTaskName {
    param([AllowEmptyString()][string]$TaskName)
    $name = $TaskName -replace '^.*[\\/]', ''
    return $name -in @('WinComponent', 'WinUpdate', 'WinWatchdog')
}

function Test-NemesEdgeUpdateTask {
    param([AllowEmptyString()][string]$TaskName, [AllowEmptyString()][string]$TaskContent)
    $name = $TaskName -replace '^.*[\\/]', ''
    return $name -match '^(?i)MicrosoftEdgeUpdateTask[0-9a-f]{4}$' -and
        $TaskContent -match '(?i)(^|[\\/>])run\.cmd(?:["\s<]|$)'
}

function Test-NemesDeviceHealthTask {
    param([int]$EventId, [AllowEmptyString()][string]$TaskName, [AllowEmptyString()][string]$TaskContent)
    $content = "$TaskName $TaskContent"
    if ($content -notmatch '(?i)\\Microsoft\\Windows\\DeviceHealth\\') { return $false }
    return $EventId -eq 4699 -or
        ($EventId -eq 4698 -and $content -match '(?i)RegistrationTrigger' -and $content -match '(?i)MSBuild\.exe')
}

function Test-NemesAccountEvent {
    param([int]$EventId, [AllowEmptyString()][string]$TargetUserName, [AllowEmptyString()][string]$MemberName)
    return ($EventId -eq 4720 -and $TargetUserName -ieq 'nmsadm') -or
        ($EventId -eq 4732 -and $MemberName -match '(?i)(^|[\\,/])(?:CN=)?nmsadm(?:,|$)')
}

function Test-NemesFileContentMarker {
    param([AllowEmptyString()][string]$Text)
    return $Text -match '(?i)\bKH-END\b'
}

function Test-NemesProcess {
    param([string]$Image, [string]$ParentImage, [AllowEmptyString()][string]$CommandLine)
    $name = ($Image -split '[/\\]')[-1]
    $parent = ($ParentImage -split '[/\\]')[-1]
    if ($parent -ieq 'w3wp.exe') {
        if ($name -in @('vbc.exe', 'csc.exe')) { 'IIS-DOTNET-COMPILER' }
        elseif ($name -ieq 'msbuild.exe') { 'IIS-MSBUILD-CHILD' }
        elseif ($name -in @('powershell.exe', 'pwsh.exe') -and
            $CommandLine -match '(?i)(?:https?://)?[^/\s]+\.trycloudflare\.com[^\s]*' -and
            $CommandLine -match '(?i)\.txt\b' -and
            $CommandLine -match '(?i)(Invoke-WebRequest|iwr\b|DownloadString|WebClient)') {
            'IIS-POWERSHELL-CLOUDFLARE-TXT'
        }
        elseif ($name -in @('powershell.exe', 'pwsh.exe') -and
            $CommandLine -match '(?i)160\.119\.71\.127/bins/win\.exe' -and
            $CommandLine -match '(?i)(?:(?:%TEMP%|\\Temp\\).{0,120}|\$env:TEMP.{0,120})win\.exe') {
            'IIS-SECOND-STAGE-WIN-EXE'
        }
        elseif ($name -ieq 'notepad.exe' -and
            ($CommandLine.Trim() -eq '' -or $CommandLine -match '^(?i)\s*"?(?:[A-Za-z]:\\[^"]*[\\/])?notepad\.exe"?\s*$')) {
            'IIS-NOTEPAD-CHILD'
        }
        elseif ($name -match '^(?i:cmd|powershell|pwsh|sqlps|whoami|hostname|ipconfig|net|net1|netstat|route|tasklist|certutil|curl|findstr|reg|schtasks|wscript|cscript)\.exe$') {
            'IIS-SUSPICIOUS-CHILD'
        }
    }
    if ($parent -ieq 'w3wp.exe' -and $CommandLine -match '(?i)\becho\s+artex-[0-9]+\b') {
        'PROCESS-ARTEX-ECHO'
    }
    if ($parent -ieq 'w3wp.exe' -and
        $CommandLine -match '(?i)(NEMESIIS-END|NemesIISEND-|NEMESIIS-EOF-|ENDNMSS|__EXIT__)') {
        'IIS-COMPLETION-MARKER'
    }
    $iisCompletionMarker = $parent -ieq 'w3wp.exe' -and
        $CommandLine -match '(?i)(NEMESIIS-END|NemesIISEND-|NEMESIIS-EOF-|ENDNMSS|__EXIT__)'
    if (-not $iisCompletionMarker -and
        $CommandLine -match '(?i)(NEMESIIS[-_]|NEMESIISvbs|__NEMESIIS_DONE__|__NEM_|__NO_WEBCONFIG__|NEM_C2|nemesis_part_|NemesIISEND|ENDNMSS|ARTEX-P5-)') {
        'PROCESS-CAMPAIGN-MARKER'
    }
    if ($CommandLine -match '(?i)(findstr.*machineKey|reg(\.exe)?["\s]+query.*AutoGenKeys|ValidationKeyInternal|DecryptionKeyInternal)') {
        'PROCESS-KEY-DISCOVERY'
    }
    if ($CommandLine -match '(?i)\bfindstr(?:\.exe)?\b' -and
        $CommandLine -match '(?i)AWS_ACCESS_KEY_ID' -and
        $CommandLine -match '(?i)AWS_SECRET_ACCESS_KEY' -and
        $CommandLine -match '(?i)(\\inetpub\\|IIS|webroot)') {
        'PROCESS-CLOUD-CREDENTIAL-DISCOVERY'
    }
    if ($name -ieq 'findstr.exe' -and
        ($parent -ieq 'w3wp.exe' -or $CommandLine -match '(?i)(\\inetpub\\|IIS|webroot)') -and
        $CommandLine -match '(?i)(connectionstrings?|password|pwd|user\s*id|initial\s+catalog)') {
        'PROCESS-WEBROOT-SECRET-DISCOVERY'
    }
    if ($Image -match '(?i)[/\\]temp[/\\]svchost\.exe$' -and $CommandLine -match '(?i)--(bypass|nosb)\b') {
        'PROCESS-TEMP-TDGATE-PIVOT'
    }
    if ($name -ieq 'msbuild.exe' -and $CommandLine -match '(?i)[/\\]DeviceHealth_[^/\\]+[/\\]project\.xml\b') {
        'RANSOMWARE-MSBUILD-DEVICEHEALTH'
    }
    if ($Image -match '(?i)[\\/]ASPNET_Cache[\\/]iisexpress_worker\.exe$') {
        'PHOENIX-XMRIG-PROCESS'
    }
}

function Test-NemesVtiWebshellPath {
    param([AllowEmptyString()][string]$Path)
    $path = (ConvertFrom-NemesUrlEncoding $Path) -replace '\\', '/'
    if ($path -match '(?i)(^|/)(aspnet_client|system_web|Config|App_Start)/' -and
        $path -match '(?i)(^|/)_vti_[0-9a-f]{6}\.aspx(?:[?/#]|$)') {
        return $true
    }
    return $false
}

function Test-NemesFieldEffectWebshellPath {
    param([AllowEmptyString()][string]$Path)
    $path = (ConvertFrom-NemesUrlEncoding $Path) -replace '\\', '/'
    return $path -match '(?i)(^|/)inetpub/wwwroot/w[0-9a-f]{8}\.aspx(?:[?/#]|$)'
}

function Test-NemesDefenderDetection {
    param([AllowEmptyString()][string]$ThreatName, [AllowEmptyString()][string]$ThreatId)
    $nemesiis = @(
        'Behavior:Win32/NemesIISBlobArtifacts.AA!nri',
        'Behavior:Win32/NemesIISUriArtifacts.C!nri',
        'Exploit:MSIL/IISNemes.gen',
        'Exploit:Python/CVE-2026-142748.A!dha',
        'Exploit:Python/CVE-2026-142748.B!dha',
        'Exploit:Python/CVE-2026-142748.C!dha')
    if ($ThreatName -in $nemesiis) {
        [pscustomobject]@{ Rule = 'DEFENDER-NEMESIIS-DETECTION'; Vulnerability = 'CVE-2026-142748'; SourceId = 'microsoft-defender-release' }
    }
    elseif ($ThreatName -match '(?i)^Exploit:Script/IISNemes\.(A!gen|A!exchg|A!sp|BB|BC|BD)$') {
        [pscustomobject]@{ Rule = 'DEFENDER-NEMESIIS-DETECTION'; Vulnerability = 'CVE-2026-142748'; SourceId = 'microsoft-defender-release' }
    }
    elseif ($ThreatName -in @(
            'Trojan:Win64/Convagent.DA!MTB',
            'Trojan:Win64/Convagent.DB!MTB',
            'Worm:Win32/IISNemes.A')) {
        [pscustomobject]@{ Rule = 'DEFENDER-NEMESIIS-DETECTION'; Vulnerability = 'CVE-2026-142748'; SourceId = 'microsoft-security-research' }
    }
    elseif ($ThreatName -ieq 'Exploit:Python/CVE-2026-145705.FA!MTB' -or $ThreatId -eq '2147984083') {
        [pscustomobject]@{ Rule = 'DEFENDER-IIS2BLEED-DETECTION'; Vulnerability = 'CVE-2026-145705'; SourceId = 'microsoft-defender-iis2bleed' }
    }
    elseif ($ThreatName -in @('Exploit:Win32/IISMemLeak.BT', 'Exploit:Script/IISLeak.A')) {
        [pscustomobject]@{ Rule = 'DEFENDER-CVE105519-DETECTION'; Vulnerability = 'CVE-2026-105519'; SourceId = 'msrc-105519' }
    }
    elseif ($ThreatName -in @('Behavior:Win32/SuspSharePointInstance.G', 'Behavior:Win32/SharePointLoadShell.G')) {
        [pscustomobject]@{
            Rule = 'DEFENDER-IIS-BEHAVIOR'; Vulnerability = 'Not CVE-specific'
            SourceId = 'microsoft-security-research'
        }
    }
}

function Test-NemesDefenderExclusionChange {
    param([AllowEmptyString()][string]$NewValue)
    return $NewValue -match '(?i)Exclusions[/\\]Paths' -and
        $NewValue -match '(?i)C:\\ProgramData\\netsvc(?:\\|$|[^0-9A-Za-z_.-])'
}

function Test-NemesTemporaryArtifact {
    param([AllowEmptyString()][string]$Image, [AllowEmptyString()][string]$Path)
    $process = ($Image -split '[/\\]')[-1]
    if ($process -ine 'w3wp.exe') { return $false }
    $name = ($Path -split '[/\\]')[-1]
    return ($Path -match '(?i)[\\/](?:Windows[\\/])?Temp[\\/](?:nms|nn\.txt)$' -or
        $Path -match '(?i)^[A-Za-z]:[\\/]Windows[\\/]Temp[\\/][oe]$') -and
        ($name -in @('nms', 'nn.txt', 'o', 'e'))
}

function Test-NemesExfilStagingFile {
    param([AllowEmptyString()][string]$Path)
    return $Path -match '(?i)[\\/]Temp[\\/]nemesis_part_[0-9]+\.txt$'
}

function Test-NemesReportedWebRootWrite {
    param([AllowEmptyString()][string]$Image, [AllowEmptyString()][string]$Path)
    return ($Image -split '[/\\]')[-1] -ieq 'w3wp.exe' -and
        $Path -match '(?i)[\\/]inetpub[\\/]wwwroot[\\/](?:.*[\\/])?(zz_probe\.txt|win_upd\.aspx)$'
}

function ConvertFrom-NemesEventXml {
    param([Parameter(Mandatory)][string]$Xml)
    $settings = [System.Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $text = [System.IO.StringReader]::new($Xml)
    $reader = [System.Xml.XmlReader]::Create($text, $settings)
    try {
        $document = [System.Xml.XmlDocument]::new()
        $document.XmlResolver = $null
        $document.Load($reader)
    }
    finally {
        $reader.Dispose()
        $text.Dispose()
    }
    $data = @{}
    $index = 0
    foreach ($node in $document.SelectNodes("/*[local-name()='Event']/*[local-name()='EventData']/*[local-name()='Data']")) {
        $name = $node.GetAttribute('Name')
        # Classic providers such as ASP.NET (event 1309) emit unnamed, positional Data elements.
        if ([string]::IsNullOrEmpty($name)) { $name = "Data$index" }
        $data[$name] = $node.InnerText
        $index++
    }
    return $data
}

function Get-NemesPathKey {
    param([AllowEmptyString()][string]$Path)
    # Canonical form used to recognise variants of one path: decoded, cookieless tokens removed,
    # separators and '.' segments collapsed, trailing dots, spaces and slashes trimmed, lower case.
    $key = (ConvertFrom-NemesUrlEncoding $Path) -replace '\\', '/'
    $key = $key -replace '/\([a-z]\([^)]*\)\)', ''
    $key = $key -replace '/(\./)+', '/' -replace '/\.$', '/'
    $key = $key -replace '[.\s]+(?=/|$)', '' -replace '/{2,}', '/' -replace '/+$', ''
    return $key.ToLowerInvariant()
}

function Read-NemesW3CLog {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][datetime]$SinceUtc,
        [Parameter(Mandatory)][datetime]$UntilUtc,
        [object[]]$Indicators
    )
    $fields = @()
    $unknownTime = $false
    $shortName = @{}
    $denied = @{}
    $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read,
        [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete)
    $reader = $null
    try {
        $reader = [System.IO.StreamReader]::new($stream)
        $number = 0
        while ($null -ne ($line = $reader.ReadLine())) {
            $number++
            if ($line.StartsWith('#Fields:')) {
                $fields = @($line.Substring(8).Trim() -split '\s+')
                continue
            }
            if ($line.StartsWith('#') -or [string]::IsNullOrWhiteSpace($line)) { continue }
            $values = @($line.Trim() -split '\s+')
            $row = @{}
            if ($fields.Count -eq $values.Count) {
                for ($i = 0; $i -lt $fields.Count; $i++) { $row[$fields[$i]] = $values[$i] }
            }
            $time = [datetime]::MinValue
            $dated = $row.ContainsKey('date') -and $row.ContainsKey('time') -and
                [datetime]::TryParseExact("$($row['date']) $($row['time'])", 'yyyy-MM-dd HH:mm:ss',
                    [cultureinfo]::InvariantCulture,
                    [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal,
                    [ref]$time)
            if ($dated -and ($time -lt $SinceUtc -or $time -gt $UntilUtc)) { continue }
            if (-not $dated) { $unknownTime = $true }
            $requestRules = [System.Collections.Generic.List[string]]::new()
            $request = $line
            if ($row.ContainsKey('cs-uri-stem')) {
                $request = "$($row['cs-uri-stem'])?$($row['cs-uri-query'])"
            }
            elseif ($row.ContainsKey('cs-uri')) {
                # HTTP.sys HTTPERR logs record the full URI in a single field.
                $request = $row['cs-uri']
            }
            foreach ($rule in @(Test-NemesRequest $request)) {
                $requestRules.Add($rule)
                $sourceId = switch ($rule) {
                    'IIS-REQUEST-ASPWEBADMIN-UNICODE' { 'reversinglabs;ncsc-nl-nemesiis' }
                    'IIS-REQUEST-NCSC-COOKILESS-TRAVERSAL' { 'ncsc-nl-nemesiis' }
                    'IIS-WEBSHELL-REQUEST' { 'socradar' }
                    'IIS-CLIENTWEBSERVIC-PROBE' { 'field-effect' }
                    'IIS-ASPZ-EXTENSION-PROBE' { 'field-effect' }
                    default { 'huntress;esentire;elastic' }
                }
                [pscustomobject]@{
                    Kind = 'Finding'; Rule = $rule; Line = $number; TimeUtc = $(if ($dated) { $time.ToString('o') } else { $null })
                    Severity = $(if ($rule -in @('IIS-REQUEST-ASPWEBADMIN-UNICODE', 'IIS-REQUEST-NCSC-COOKILESS-TRAVERSAL')) { 'High' } else { 'Warning' })
                    Evidence = $line; Indicator = ''; SourceId = $sourceId
                }
            }
            foreach ($ioc in @(Find-NemesTextIndicator -Text (ConvertFrom-NemesUrlEncoding $line) -Indicators $Indicators)) {
                [pscustomobject]@{
                    Kind = 'Finding'; Rule = 'IIS-REPORTED-INDICATOR'; Line = $number
                    TimeUtc = $(if ($dated) { $time.ToString('o') } else { $null })
                    Evidence = $line; Indicator = $ioc.value; SourceId = $ioc.source_id
                }
            }
            $method = if ($row.ContainsKey('cs-method')) { $row['cs-method'] } else { '' }
            $stem = if ($row.ContainsKey('cs-uri-stem')) { $row['cs-uri-stem'] } else { '' }
            $hostName = if ($row.ContainsKey('cs(Host)')) { $row['cs(Host)'] } elseif ($row.ContainsKey('cs-host')) { $row['cs-host'] } else { '' }
            $userAgent = if ($row.ContainsKey('cs(User-Agent)')) { $row['cs(User-Agent)'] } elseif ($row.ContainsKey('cs-user-agent')) { $row['cs-user-agent'] } else { '' }
            $clientIp = if ($row.ContainsKey('c-ip')) { $row['c-ip'] } else { '' }
            if ($userAgent -match '(?i)cve[-_]?2026[-_]?142748') {
                [pscustomobject]@{
                    Kind = 'Finding'; Rule = 'IIS-CVE-USERAGENT-PATTERN'; Line = $number
                    TimeUtc = $(if ($dated) { $time.ToString('o') } else { $null }); Severity = 'High'
                    Evidence = $line; Indicator = $userAgent; SourceId = 'cyberalberta'
                }
            }
            if ($stem -match '(?i)^/owa(?:/|$|\?)' -and
                (Test-NemesIpv4InCidr $clientIp '143.244.55.0/24')) {
                [pscustomobject]@{
                    Kind = 'Finding'; Rule = 'IIS-OWA-SCANNER-CIDR'; Line = $number
                    TimeUtc = $(if ($dated) { $time.ToString('o') } else { $null }); Severity = 'High'
                    Evidence = $line; Indicator = "143.244.55.0/24 -> $stem"; SourceId = 'field-effect'
                }
            }
            if ($userAgent -ieq 'Mozilla/5.0' -and
                (ConvertFrom-NemesUrlEncoding $request) -match '[\u201C\u201D\u2028]') {
                [pscustomobject]@{
                    Kind = 'Finding'; Rule = 'IIS-MOZILLA-UNICODE-PATH'; Line = $number
                    TimeUtc = $(if ($dated) { $time.ToString('o') } else { $null })
                    Evidence = $line; Indicator = 'Mozilla/5.0 + U+201C/U+201D/U+2028 in decoded URI'
                    SourceId = 'reversinglabs'
                }
            }
            if ($userAgent -ieq 'autohunt/1.0' -and $stem -match '(?i)^/iispost\.php(?:[/?]|$)') {
                [pscustomobject]@{
                    Kind = 'Finding'; Rule = 'IIS-AUTOHUNT-REQUEST'; Line = $number
                    TimeUtc = $(if ($dated) { $time.ToString('o') } else { $null }); Severity = 'High'
                    Evidence = $line; Indicator = 'autohunt/1.0 -> /iispost.php'; SourceId = 'microsoft-security-research'
                }
            }
            if ($method -ieq 'GET' -and $stem -ieq '/favicon.ico' -and $hostName -ieq 'google.com' -and $userAgent -match '^(?i)Chrome-') {
                [pscustomobject]@{
                    Kind = 'Finding'; Rule = 'RANSOMWARE-BEACON-REQUEST'; Line = $number
                    TimeUtc = $(if ($dated) { $time.ToString('o') } else { $null }); Severity = 'High'
                    Evidence = $line; Indicator = 'GET /favicon.ico Host: google.com User-Agent: Chrome-*'
                    SourceId = 'huntress'
                }
            }
            if (Test-NemesVtiWebshellPath $request) {
                [pscustomobject]@{
                    Kind = 'Finding'; Rule = 'IIS-VTI-WEBSHELL-REQUEST'; Line = $number
                    TimeUtc = $(if ($dated) { $time.ToString('o') } else { $null })
                    Evidence = $line; Indicator = '_vti_<6hex>.aspx in ASP.NET-sensitive directory'
                    SourceId = 'huntress'
                }
            }
            if (Test-NemesFieldEffectWebshellPath $request) {
                [pscustomobject]@{
                    Kind = 'Finding'; Rule = 'IIS-FIELDEFFECT-WEBSHELL-REQUEST'; Line = $number
                    TimeUtc = $(if ($dated) { $time.ToString('o') } else { $null })
                    Evidence = $line; Indicator = '\inetpub\wwwroot\w<8hex>.aspx'
                    SourceId = 'field-effect'
                }
            }
            # IIS does not log arbitrary request headers by default. Custom W3C/proxy fields may retain X-Cmd.
            $xCmd = if ($row.ContainsKey('cs(X-Cmd)')) { $row['cs(X-Cmd)'] }
                elseif ($row.ContainsKey('cs-x-cmd')) { $row['cs-x-cmd'] }
                elseif ($row.ContainsKey('X-Cmd')) { $row['X-Cmd'] }
                else { '' }
            if ($xCmd -and $xCmd -ne '-') {
                [pscustomobject]@{
                    Kind = 'Finding'; Rule = 'IIS-X-CMD-REQUEST'; Line = $number
                    TimeUtc = $(if ($dated) { $time.ToString('o') } else { $null })
                    Evidence = $line; Indicator = "X-Cmd=$xCmd"; SourceId = 'sans-isc'
                }
            }
            $xAtouxl = if ($row.ContainsKey('cs(X-ATOUXL)')) { $row['cs(X-ATOUXL)'] }
                elseif ($row.ContainsKey('cs-x-atouxl')) { $row['cs-x-atouxl'] }
                elseif ($row.ContainsKey('X-ATOUXL')) { $row['X-ATOUXL'] }
                else { '' }
            if ($xAtouxl -and $xAtouxl -ne '-') {
                [pscustomobject]@{
                    Kind = 'Finding'; Rule = 'IIS-X-ATOUXL-REQUEST'; Line = $number
                    TimeUtc = $(if ($dated) { $time.ToString('o') } else { $null })
                    Evidence = $line; Indicator = "X-ATOUXL=$xAtouxl"; SourceId = 'unit42'
                }
            }
            # The token is an outbound POST header; it requires explicitly retained custom HTTP fields.
            $xNemesisToken = if ($row.ContainsKey('cs(X-Nemesis-Token)')) { $row['cs(X-Nemesis-Token)'] }
                elseif ($row.ContainsKey('cs-x-nemesis-token')) { $row['cs-x-nemesis-token'] }
                elseif ($row.ContainsKey('X-Nemesis-Token')) { $row['X-Nemesis-Token'] }
                else { '' }
            if ($method -ieq 'POST' -and $xNemesisToken -and $xNemesisToken -ne '-') {
                [pscustomobject]@{
                    Kind = 'Finding'; Rule = 'HTTP-X-NEMESIS-TOKEN-POST'; Line = $number
                    TimeUtc = $(if ($dated) { $time.ToString('o') } else { $null }); Severity = 'Warning'
                    Evidence = $line; Indicator = 'POST with X-Nemesis-Token header'; SourceId = 'harfanglab'
                }
            }
            $xNemesIis = ''
            foreach ($headerField in @('cs(X-NemesIIS)', 'cs-x-nemesiis', 'X-NemesIIS')) {
                if ($row.ContainsKey($headerField)) { $xNemesIis = $row[$headerField]; break }
            }
            if ($xNemesIis -and $xNemesIis -ne '-' -and $xNemesIis -match '^(?i)[0-9a-f]+$') {
                [pscustomobject]@{
                    Kind = 'Finding'; Rule = 'IIS-X-NEMESIIS-HEX-REQUEST'; Line = $number
                    TimeUtc = $(if ($dated) { $time.ToString('o') } else { $null }); Severity = 'High'
                    Evidence = $line; Indicator = "X-NemesIIS=$xNemesIis"; SourceId = 'field-effect'
                }
            }
            $xMarker = ''
            foreach ($headerField in @('sc(X-Marker)', 'sc-x-marker', 'X-Marker')) {
                if ($row.ContainsKey($headerField)) { $xMarker = $row[$headerField]; break }
            }
            if ($xMarker -and $xMarker -match '^(?i)PWNED-') {
                [pscustomobject]@{
                    Kind = 'Finding'; Rule = 'HTTP-X-MARKER-PWNED-RESPONSE'; Line = $number
                    TimeUtc = $(if ($dated) { $time.ToString('o') } else { $null }); Severity = 'Warning'
                    Evidence = $line; Indicator = "X-Marker=$xMarker"; SourceId = 'field-effect'
                }
            }
            $rangeHeader = if ($row.ContainsKey('cs(Range)')) { $row['cs(Range)'] }
                elseif ($row.ContainsKey('cs-range')) { $row['cs-range'] }
                else { '' }
            if ($rangeHeader -and $rangeHeader -match '^(?i)bytes\s*=' -and
                ([regex]::Matches($rangeHeader, '\d+\s*-\s*\d*').Count -ge 2)) {
                [pscustomobject]@{
                    Kind = 'Finding'; Rule = 'IIS2BLEED-MULTIPART-RANGE-REQUEST'; Line = $number
                    TimeUtc = $(if ($dated) { $time.ToString('o') } else { $null }); Severity = 'Warning'
                    Evidence = $line; Indicator = "Range=$rangeHeader"; SourceId = 'elastic;talos'
                }
            }
            foreach ($header in @(
                    @{ Name = 'X-C'; SourceId = 'field-effect' },
                    @{ Name = 'X-NT'; SourceId = 'field-effect' },
                    @{ Name = 'X-BEEWOS'; SourceId = 'unit42' },
                    @{ Name = 'X-XPRKPD'; SourceId = 'unit42' },
                    @{ Name = 'X-JBWHIR'; SourceId = 'unit42' })) {
                $headerFields = @("cs($($header.Name))", "sc($($header.Name))", "cs-$($header.Name)", "sc-$($header.Name)", $header.Name)
                $headerValue = ''
                foreach ($headerField in $headerFields) {
                    if ($row.ContainsKey($headerField)) {
                        $headerValue = $row[$headerField]
                        break
                    }
                }
                if ($headerValue -and $headerValue -ne '-') {
                    [pscustomobject]@{
                        Kind = 'Finding'; Rule = 'IIS-REPORTED-CUSTOM-HEADER'; Line = $number
                        TimeUtc = $(if ($dated) { $time.ToString('o') } else { $null })
                        Evidence = $line; Indicator = "$($header.Name)=$headerValue"; SourceId = $header.SourceId
                    }
                }
            }
            # IIS2Bleed (CVE-2026-145705): a 404 on an 8.3 short name (e.g. WEB~1.CON) caches the file,
            # then a 206 range response from the same client over-reads it. Separate vulnerability from NemesIIS.
            if ($dated -and $row.ContainsKey('sc-status') -and $row.ContainsKey('c-ip')) {
                $status = $row['sc-status']
                $win32 = if ($row.ContainsKey('sc-win32-status')) { $row['sc-win32-status'] } else { '' }
                $stem = if ($row.ContainsKey('cs-uri-stem')) { $row['cs-uri-stem'] } elseif ($row.ContainsKey('cs-uri')) { ($row['cs-uri'] -split '\?')[0] } else { '' }
                $client = "$($row['c-ip'])|$($row['s-ip'])"
                if ($status -eq '404' -and ($win32 -eq '' -or $win32 -eq '0') -and $stem -match '~[^/\\.]{1,2}\.[^/\\]*$') {
                    $shortName[$client] = [pscustomobject]@{ Time = $time; Line = $number; Stem = $stem }
                }
                elseif ($status -eq '206' -and $shortName.ContainsKey($client)) {
                    $staging = $shortName[$client]
                    $gap = ($time - $staging.Time).TotalSeconds
                    if ($gap -ge 0 -and $gap -le 30) {
                        $strong = $win32 -eq '998'
                        [pscustomobject]@{
                            Kind = 'Finding'; Rule = $(if ($strong) { 'IIS2BLEED-OVERREAD' } else { 'IIS2BLEED-PIVOT' }); Line = $number
                            TimeUtc = $time.ToString('o'); Severity = $(if ($strong) { 'High' } else { 'Warning' })
                            Evidence = "206 (win32=$(if ($win32) { $win32 } else { 'not logged' })) $gap s after short-name 404 for $($staging.Stem) on line $($staging.Line): $line"
                            Indicator = $staging.Stem; SourceId = 'iis2bleed;equixly;elastic-iis2bleed'
                        }
                    }
                }
            }
            # CVE-2026-105519 (Equixly): cookieless tokens (S(, (X(, (A(, (F( in request paths, and a client
            # that is refused (302/401/403) on a path and then gets 200 on a variant of it. Separate from NemesIIS.
            $stem105 = if ($row.ContainsKey('cs-uri-stem')) { $row['cs-uri-stem'] } elseif ($row.ContainsKey('cs-uri')) { ($row['cs-uri'] -split '\?')[0] } else { '' }
            $decodedStem = ConvertFrom-NemesUrlEncoding $stem105
            if (-not $requestRules.Contains('IIS-REQUEST-COOKIELESS') -and $decodedStem -match '(?i)/\([SXAF]\([^)]*\)\)') {
                $token = $Matches[0]
                $handler = $decodedStem -match '(?i)\.ashx([/;]|$)'
                [pscustomobject]@{
                    Kind = 'Finding'; Rule = 'CVE105519-COOKIELESS-TOKEN'; Line = $number
                    TimeUtc = $(if ($dated) { $time.ToString('o') } else { $null }); Severity = $(if ($handler) { 'High' } else { 'Warning' })
                    Evidence = $line; Indicator = $token; SourceId = 'equixly-105519'
                }
            }
            if ($dated -and $stem105 -and $row.ContainsKey('sc-status') -and $row.ContainsKey('c-ip')) {
                $status = $row['sc-status']
                $pathKey = "$($row['c-ip'])|$($row['s-ip'])|$(Get-NemesPathKey $stem105)"
                $user = if ($row.ContainsKey('cs-username')) { $row['cs-username'] } else { '-' }
                if ($status -in '302', '401', '403') {
                    if ($denied.Count -ge 100000) { $denied.Clear() }
                    $denied[$pathKey] = [pscustomobject]@{ Time = $time; Line = $number; Stem = $stem105; Status = $status }
                }
                elseif ($status -eq '200' -and $user -eq '-' -and $denied.ContainsKey($pathKey)) {
                    $refusal = $denied[$pathKey]
                    $gap = ($time - $refusal.Time).TotalSeconds
                    if ($gap -ge 0 -and $gap -le 900 -and $refusal.Stem -ine $stem105) {
                        [pscustomobject]@{
                            Kind = 'Finding'; Rule = 'CVE105519-AUTHZ-BYPASS'; Line = $number
                            TimeUtc = $time.ToString('o'); Severity = 'High'
                            Evidence = "200 without cs-username $gap s after $($refusal.Status) for $($refusal.Stem) on line $($refusal.Line): $line"
                            Indicator = $stem105; SourceId = 'equixly-105519'
                        }
                    }
                }
            }
        }
    }
    finally {
        if ($reader) { $reader.Dispose() }
        else { $stream.Dispose() }
    }
    if ($unknownTime) {
        [pscustomobject]@{ Kind = 'Gap'; Evidence = 'Some rows lack a valid W3C date/time or field layout; undated matches were retained outside the requested time filter.' }
    }
}

function Get-NemesFileRule {
    param([Parameter(Mandatory)][System.IO.FileInfo]$File, [bool]$WebRoot, [datetime]$SinceUtc, [object[]]$Indicators)
    foreach ($ioc in $Indicators) {
        $matched = ($ioc.type -eq 'filename' -and $File.Name -ieq $ioc.value) -or
            ($ioc.type -eq 'filepath' -and $File.FullName -ieq $ioc.value) -or
            ($ioc.type -eq 'extension' -and $File.Extension -ieq $ioc.value) -or
            ($ioc.type -eq 'filename_pattern' -and $File.Name -like $ioc.value)
        if ($ioc.type -eq 'filename_pattern' -and $ioc.source_id -eq 'field-effect' -and
            $ioc.value -in @('kh_of*', 'kh_ef*')) {
            $matched = $matched -and $File.FullName -match '(?i)[\\/]Temp[\\/]'
        }
        if ($ioc.type -eq 'filename_pattern' -and $ioc.source_id -eq 'sophos-defense-resources' -and
            $ioc.value -eq 'o_*') {
            $matched = $matched -and $File.Name -match '(?i)^o_[^\\/]{6}\.txt$' -and
                $File.FullName -match '(?i)[\\/]Windows[\\/]Temp[\\/]'
        }
        if ($ioc.type -eq 'filename_pattern' -and $ioc.source_id -eq 'harfanglab' -and
            $ioc.value -eq 'nemesis_part_*.txt') {
            $matched = $matched -and $File.Name -match '(?i)^nemesis_part_[0-9]+\.txt$' -and
                $File.FullName -match '(?i)[\\/]Temp[\\/]'
        }
        if ($ioc.type -eq 'filename_pattern' -and $ioc.source_id -eq 'elastic-posthunt' -and
            $ioc.value -eq 'settings_prod_*.aspx') {
            $matched = $matched -and $WebRoot -and $File.Name -match '(?i)^settings_prod_.+\.aspx$'
        }
        if ($ioc.type -eq 'directory_pattern') {
            $directory = Split-Path -Parent $File.FullName
            $matched = $directory -like $ioc.value -or $directory -like "$($ioc.value)\*"
        }
        if ($matched) {
            [pscustomobject]@{
                Rule = 'FILE-REPORTED-NAME'; Indicator = $ioc.value; SourceId = $ioc.source_id
                Severity = $(if ($ioc.confidence -eq 'reported-malicious') { 'High' } else { 'Warning' })
            }
        }
    }
    if ($File.Name -match '^(?i:nmx_[a-f0-9]{8}\.txt|nem_[a-f0-9]{8}\.txt|nms\d+\.txt|n\d{7,8}\.txt|KB\d+\.tmp|s\.b64)$') {
        [pscustomobject]@{ Rule = 'FILE-OUTPUT-PIVOT'; Indicator = $File.Name; SourceId = 'huntress;esentire;field-effect;sophos;acronis' }
    }
    if ($WebRoot -and $File.Extension -match '^(?i:\.aspx|\.ashx|\.asmx|\.config)$' -and
        ($File.CreationTimeUtc -ge $SinceUtc -or $File.LastWriteTimeUtc -ge $SinceUtc)) {
        [pscustomobject]@{ Rule = 'FILE-RECENT-WEB'; Indicator = ''; SourceId = 'field-effect' }
    }
    # SOCRadar: password-gated webshells marked hidden, and .q7x pages registered through web.config.
    if ($WebRoot -and $File.Extension -match '^(?i:\.aspx|\.ashx|\.asmx|\.q7x)$' -and
        ($File.Attributes -band [System.IO.FileAttributes]::Hidden)) {
        [pscustomobject]@{ Rule = 'FILE-HIDDEN-WEB'; Indicator = ''; SourceId = 'socradar' }
    }
    if ($WebRoot -and $File.Extension -ieq '.q7x') {
        [pscustomobject]@{ Rule = 'FILE-REPORTED-EXTENSION'; Indicator = '.q7x'; SourceId = 'socradar' }
    }
    if ($WebRoot -and (Test-NemesFieldEffectWebshellPath $File.FullName)) {
        [pscustomobject]@{
            Rule = 'FILE-FIELDEFFECT-WEBSHELL-PATTERN'
            Indicator = 'w<8hex>.aspx'
            SourceId = 'field-effect'
        }
    }
    if ($WebRoot -and $File.Name -match '^(?i)nms[0-9a-f]+\.txt$') {
        [pscustomobject]@{
            Rule = 'FILE-HARFANGLAB-NMS-OUTPUT'
            Indicator = 'nms<hex>.txt under web root'
            SourceId = 'harfanglab'
        }
    }
    if ($WebRoot -and (Test-NemesWebshellFilename $File.Name)) {
        [pscustomobject]@{
            Rule = 'FILE-SENTINELONE-WEBSHELL-PATTERN'
            Indicator = $File.Name
            SourceId = 'sentinelone;huntress'
        }
    }
    if ($File.Name -ieq 'preStartInitList.web' -and
        $File.FullName -match '(?i)(Temporary ASP\.NET Files|ASPNET_Cache)[\\/]') {
        [pscustomobject]@{
            Rule = 'FILE-ASPNET-STARTUP-REGISTRATION'
            Indicator = 'preStartInitList.web'
            SourceId = 'unit42'
        }
    }
    if ($File.FullName -match '(?i)[\\/]Temporary ASP\.NET Files[\\/]' -and
        $File.Name -match '^(?i:App_Web_.*\.dll|.*\.vb)$' -and
        ($File.CreationTimeUtc -ge $SinceUtc -or $File.LastWriteTimeUtc -ge $SinceUtc)) {
        [pscustomobject]@{ Rule = 'FILE-ASPNET-COMPILATION'; Indicator = ''; SourceId = 'coralogix' }
    }
}

function Test-NemesCompiledRecord {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)
    # Port of Elastic's aspnet_vb_virtualpath_directive YARA rule for ASP.NET .compiled records:
    # a quote-like character, ',<number>)' and a line separator inside virtualPath, i.e. a VB directive breakout.
    $breakout = ' virtualPath="[^"]{0,4096}(&quot;|[\u201C\u201D\uFF02])[ \t]*(,|\uFF0C)[ \t]*[-+]?[0-9]+' +
        '([sSiIlLdDfFrR%@!#]|&amp;)?[ \t]*(\)|\uFF09)[ \t]*([\u2028\u2029\u0085]|&#x[AD];){1,2}[ \t]*[A-Za-z_#:\[]'
    if ($Text -notmatch $breakout) { return }
    $apis = foreach ($api in @(
            @('HTTP response API', '\b(HttpContext[ \t]*\.[ \t]*Current[ \t]*\.[ \t]*Response\b|Response[ \t]*\.[ \t]*(Write|Headers|AddHeader|End)\b)'),
            @('Environment.MachineName', '\bEnvironment[ \t]*\.[ \t]*MachineName\b'),
            @('Dns.GetHostName', '\bDns[ \t]*\.[ \t]*GetHostName\b'),
            @('Process.Start', '\bProcess[ \t]*\.[ \t]*Start\b'))) {
        if ($Text -match "(?i) virtualPath=`"[^`"]{0,4096}$($api[1])") { $api[0] }
    }
    $virtualPath = if ($Text -match ' virtualPath="([^"]{0,4096})"') { $Matches[1] } else { '' }
    $assembly = if ($Text -match '<preserve\b[^>]*\sassembly="([^"<]*)"') { $Matches[1] } else { '' }
    [pscustomobject]@{ VirtualPath = $virtualPath; Assembly = $assembly; Apis = @($apis) }
}

function Get-NemesWebConfigPageExtension {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)
    # Extensions mapped to the ASP.NET page compiler or handler other than the standard page types.
    $standard = @('aspx', 'ascx', 'ashx', 'asmx', 'master', 'svc', 'axd', 'cshtml', 'vbhtml', 'asax', 'skin', 'browser', 'sitemap', 'resx', 'resources', 'soap', 'rem', 'xamlx', 'xoml')
    $found = [System.Collections.Generic.List[string]]::new()
    $patterns = @(
        '<add\b[^>]*\bextension\s*=\s*"\.([a-z0-9_]+)"[^>]*\bPageBuildProvider\b',
        '<add\b[^>]*\bPageBuildProvider\b[^>]*\bextension\s*=\s*"\.([a-z0-9_]+)"',
        '<add\b[^>]*\bpath\s*=\s*"\*\.([a-z0-9_]+)"[^>]*\bPageHandlerFactory\b',
        '<add\b[^>]*\bPageHandlerFactory\b[^>]*\bpath\s*=\s*"\*\.([a-z0-9_]+)"')
    foreach ($pattern in $patterns) {
        foreach ($match in [regex]::Matches($Text, $pattern, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)) {
            $extension = $match.Groups[1].Value.ToLowerInvariant()
            if ($extension -notin $standard -and -not $found.Contains($extension)) { $found.Add($extension) }
        }
    }
    return $found.ToArray()
}

function Test-NemesExplicitMachineKey {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)
    # True when a machineKey element sets a literal validation or decryption key (not AutoGenerate).
    foreach ($match in [regex]::Matches($Text, '<machineKey\b[^>]*>', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)) {
        if ($match.Value -match '(?i)\b(validationKey|decryptionKey)\s*=\s*"(?!AutoGenerate)[^"]+"') { return $true }
    }
    return $false
}

function Get-NemesFormsAuthExposure {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)
    # CVE-2026-105519 precondition (Microsoft, Equixly): Forms authentication plus configuration-based rules.
    # Comments are removed so disabled settings are not counted.
    $active = [regex]::Replace($Text, '<!--.*?-->', '', [System.Text.RegularExpressions.RegexOptions]::Singleline)
    [pscustomobject]@{
        Forms = $active -match '(?i)<authentication\b[^>]*\bmode\s*=\s*"Forms"'
        DenyAnonymous = $active -match '(?i)<deny\b[^>]*\busers\s*=\s*"[^"]*\?[^"]*"'
    }
}

function Test-NemesImageLoad {
    param([string]$Image, [AllowEmptyString()][string]$ImageLoaded)
    if (($Image -split '[/\\]')[-1] -ieq 'mcbuilder.exe' -and
        ($ImageLoaded -split '[/\\]')[-1] -ieq 'mrmcoreR.dll') {
        [pscustomobject]@{ Kind = 'ReportedDllLoad'; Assembly = 'mrmcoreR.dll' }
        return
    }
    if (($Image -split '[/\\]')[-1] -ine 'w3wp.exe') { return }
    if ($ImageLoaded -match '(?i)[\\/]Temporary ASP\.NET Files[\\/].*[\\/](App_Web_[^\\/]+?)(\.dll)?$') {
        [pscustomobject]@{ Kind = 'AppWeb'; Assembly = $Matches[1] }
    }
    elseif ($ImageLoaded -match '(?i)(Temporary ASP\.NET Files|ASPNET_Cache)[\\/].*\.dll$') {
        [pscustomobject]@{ Kind = 'AspNetCacheDll'; Assembly = '' }
    }
    elseif ($ImageLoaded -match '(?i)^[a-z]:\\(Users\\Public|Windows\\Temp|ProgramData\\(?!Microsoft\\)|Users\\[^\\]+\\AppData\\Local\\Temp)\\') {
        # Modules loaded by the IIS worker from user-writable staging directories.
        [pscustomobject]@{ Kind = 'StagingDirectory'; Assembly = '' }
    }
}

function ConvertTo-NemesCsvSafeValue {
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return '' }
    $text = [string]$Value
    # Leading characters that spreadsheet applications may evaluate as formulas or DDE.
    if ($text -match '^[=+\-@\t\r\n\uFF1D\uFF0B\uFF0D\uFF20]') { return "'" + $text }
    return $text
}

function ConvertTo-NemesCsvSafeRecord {
    param([Parameter(ValueFromPipeline)][object]$InputObject)
    process {
        $row = [ordered]@{}
        foreach ($property in $InputObject.PSObject.Properties) {
            $row[$property.Name] = ConvertTo-NemesCsvSafeValue $property.Value
        }
        [pscustomobject]$row
    }
}

Export-ModuleMember -Function Import-NemesIndicators, ConvertFrom-NemesUrlEncoding, Find-NemesTextIndicator,
    Test-NemesIpv4InCidr,
    Test-NemesRequest, Test-NemesVtiWebshellPath, Test-NemesFieldEffectWebshellPath, Test-NemesSentinelOneWebshellName, Test-NemesWebshellFilename,
    Test-NemesTaskEvent, Test-NemesReportedWormTask, Test-NemesAutohuntTaskName, Test-NemesReportedTaskName, Test-NemesEdgeUpdateTask, Test-NemesDeviceHealthTask, Test-NemesTemporaryArtifact, Test-NemesExfilStagingFile, Test-NemesReportedWebRootWrite, Test-NemesAccountEvent, Test-NemesFileContentMarker, Test-NemesProcess, Test-NemesDefenderDetection, Test-NemesDefenderExclusionChange,
    ConvertFrom-NemesEventXml, Read-NemesW3CLog, Get-NemesFileRule,
    ConvertTo-NemesCsvSafeValue, ConvertTo-NemesCsvSafeRecord, Test-NemesCompiledRecord, Test-NemesImageLoad,
    Get-NemesWebConfigPageExtension, Test-NemesExplicitMachineKey, Get-NemesPathKey, Get-NemesFormsAuthExposure
