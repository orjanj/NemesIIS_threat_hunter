#requires -Version 5.1
<#
.SYNOPSIS
Local, non-remediating Windows hunt for reported NemesIIS activity.
.DESCRIPTION
Reads local telemetry and optional file hashes. Writes reports only in a new
output directory. No exploit requests, payload downloads or configuration changes.
See README.md and IOCS.md for prerequisites, evidence handling and blind spots.
#>
[CmdletBinding()]
param(
    [datetime]$Since = ([datetime]'2026-12-08T00:00:00Z').ToUniversalTime(),
    [datetime]$Until = [datetime]::UtcNow,
    [string[]]$IisLogPath,
    [string[]]$WebRoot,
    [string[]]$ArtifactPath,
    [ValidateRange(1, 10000000)][int]$MaxEventsPerLog = 100000,
    [ValidateRange(1, 10000000)][int]$MaxFilesPerRoot = 100000,
    [ValidateRange(1, 1048576)][int]$MaxHashMB = 100,
    [ValidateRange(1, 1048576)][int]$MaxLogMB = 1024,
    [switch]$HashFiles,
    [string]$OutputDirectory,
    [switch]$ShowIndicators
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Numeric FileSystemRights bits, so the checks need no Windows-only enum types.
$script:ObjectWriteMask = 0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
$script:AncestorWriteMask = 0x40 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000
$script:DriveRootWriteMask = 0x40 -bor 0x40000 -bor 0x80000 -bor 0x10000000

function Get-PathSyntaxProblem {
    param([AllowEmptyString()][string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return 'Empty path.' }
    if ($Path -notmatch '^[A-Za-z]:\\') {
        return 'Not an absolute local drive path; UNC, device, relative and unexpanded paths are never accessed.'
    }
    $rest = $Path.Substring(3)
    if ($rest -match '[:*?"<>|/%]') {
        return 'Path contains rejected characters (stream separators, wildcards, forward slashes or unexpanded variables).'
    }
    foreach ($segment in $rest.Split('\')) {
        if ($segment -eq '.' -or $segment -eq '..') { return 'Relative path segments are rejected.' }
    }
    return $null
}

function Get-PathChain {
    param([string]$Path)
    $current = $Path.Substring(0, 3)
    $current
    foreach ($part in @($Path.Substring(3).Split('\') | Where-Object { $_ })) {
        $current = if ($current.EndsWith('\')) { $current + $part } else { $current + '\' + $part }
        $current
    }
}

function Get-UnsafeDirectoryReason {
    param([string]$Path)
    $problem = Get-PathSyntaxProblem $Path
    if ($problem) { return $problem }
    $drive = [System.IO.DriveInfo]::new($Path.Substring(0, 1))
    if ($drive.DriveType -ne [System.IO.DriveType]::Fixed) {
        return "Drive $($drive.Name) is $($drive.DriveType), not a local fixed drive."
    }
    # GetAttributes does not traverse a final reparse point, so each component is
    # inspected before anything beneath it is opened.
    foreach ($component in @(Get-PathChain $Path)) {
        try { $attributes = [System.IO.File]::GetAttributes($component) }
        catch { return "Directory missing or inaccessible: $component" }
        if ($attributes -band [System.IO.FileAttributes]::ReparsePoint) {
            return "Reparse point (link, junction or mount point) in path: $component"
        }
        if (-not ($attributes -band [System.IO.FileAttributes]::Directory)) { return "Not a directory: $component" }
    }
    return $null
}

function Format-Sid {
    param([string]$Sid)
    try {
        $name = ([System.Security.Principal.SecurityIdentifier]$Sid).Translate([System.Security.Principal.NTAccount]).Value
        return "$name ($Sid)"
    }
    catch { return $Sid }
}

function Get-AclProblem {
    param([string]$Path, [long]$Mask, [string[]]$TrustedSid)
    $acl = Get-Acl -LiteralPath $Path
    $sidType = [System.Security.Principal.SecurityIdentifier]
    $owner = [string]$acl.GetOwner($sidType).Value
    if ($owner -notin $TrustedSid) { "$Path is owned by untrusted principal $(Format-Sid $owner)." }
    foreach ($rule in @($acl.GetAccessRules($true, $true, $sidType))) {
        if ([string]$rule.AccessControlType -ne 'Allow') { continue }
        if (([int]$rule.PropagationFlags -band 2) -ne 0) { continue }
        $sid = [string]$rule.IdentityReference.Value
        if ($sid -in $TrustedSid) { continue }
        if (([long]$rule.FileSystemRights -band $Mask) -ne 0) {
            "$Path grants write, delete or permission rights to $(Format-Sid $sid)."
        }
    }
}

function Assert-TrustedLocation {
    param([string]$Directory, [string[]]$File, [string[]]$TrustedSid)
    $reason = Get-UnsafeDirectoryReason $Directory
    if ($reason) { throw "Refusing to use $Directory`: $reason" }
    $problems = [System.Collections.Generic.List[string]]::new()
    $chain = @(Get-PathChain $Directory)
    for ($i = 0; $i -lt $chain.Count; $i++) {
        $mask = if ($i -eq $chain.Count - 1) { $script:ObjectWriteMask }
        elseif ($i -eq 0) { $script:DriveRootWriteMask }
        else { $script:AncestorWriteMask }
        foreach ($problem in @(Get-AclProblem $chain[$i] $mask $TrustedSid)) { $problems.Add($problem) }
    }
    foreach ($path in @($File)) {
        $attributes = [System.IO.File]::GetAttributes($path)
        if ($attributes -band ([System.IO.FileAttributes]::ReparsePoint -bor [System.IO.FileAttributes]::Directory)) {
            $problems.Add("$path is not a regular file.")
            continue
        }
        foreach ($problem in @(Get-AclProblem $path $script:ObjectWriteMask $TrustedSid)) { $problems.Add($problem) }
    }
    if ($problems.Count -gt 0) {
        throw ("Refusing to run: principals other than Administrators, SYSTEM, TrustedInstaller or the current user " +
            "could modify the tool or its reports. See README 'Secure placement'.`n" + ($problems -join "`n"))
    }
}

$onWindows = [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT
if (-not $onWindows -and -not $ShowIndicators) {
    throw 'Live hunting requires Windows. Use -ShowIndicators or run the synthetic tests on other platforms.'
}
if ($onWindows) {
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
        throw 'Use 64-bit PowerShell on 64-bit Windows to avoid filesystem and registry redirection.'
    }
    $currentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $trustedSids = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464', 'S-1-3-0', $currentSid)
    Assert-TrustedLocation $PSScriptRoot @((Join-Path $PSScriptRoot 'Invoke-NemesIISHunt.ps1'), (Join-Path $PSScriptRoot 'NemesIIS.Hunting.psm1')) $trustedSids
    Assert-TrustedLocation (Join-Path $PSScriptRoot 'indicators') @(Join-Path $PSScriptRoot 'indicators\iocs.csv') $trustedSids
}
Import-Module (Join-Path $PSScriptRoot 'NemesIIS.Hunting.psm1') -Force -ErrorAction Stop
$indicators = @(Import-NemesIndicators (Join-Path $PSScriptRoot 'indicators\iocs.csv'))
$hashLookup = @{ SHA256 = @{}; SHA1 = @{} }
foreach ($ioc in $indicators) {
    $algorithm = switch ($ioc.type) { 'sha256' { 'SHA256' } 'sha1' { 'SHA1' } default { $null } }
    if (-not $algorithm) { continue }
    $key = $ioc.value.ToLowerInvariant()
    if (-not $hashLookup[$algorithm].ContainsKey($key)) { $hashLookup[$algorithm][$key] = [System.Collections.Generic.List[object]]::new() }
    $hashLookup[$algorithm][$key].Add($ioc)
}
$hashAlgorithms = @(@('SHA256', 'SHA1') | Where-Object { $hashLookup[$_].Count -gt 0 })
if ($ShowIndicators) { $indicators; return }
$Since = $Since.ToUniversalTime()
$Until = $Until.ToUniversalTime()
if ($Since -ge $Until) { throw '-Since must precede -Until.' }
$resolvePath = { param($Path) $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path) }
$IisLogPath = @($IisLogPath | Where-Object { $_ } | ForEach-Object { & $resolvePath $_ })
$WebRoot = @($WebRoot | Where-Object { $_ } | ForEach-Object { & $resolvePath $_ })
$ArtifactPath = @($ArtifactPath | Where-Object { $_ } | ForEach-Object { & $resolvePath $_ })

$reportName = 'nemesiis-{0}-{1}' -f [datetime]::UtcNow.ToString('yyyyMMddTHHmmssZ'), [guid]::NewGuid().ToString('N').Substring(0, 8)
if ($OutputDirectory) { $OutputDirectory = & $resolvePath $OutputDirectory }
else {
    $reportsRoot = Join-Path $PSScriptRoot 'reports'
    if (-not (Test-Path -LiteralPath $reportsRoot)) { $null = New-Item -ItemType Directory -Path $reportsRoot }
    $OutputDirectory = Join-Path $reportsRoot $reportName
}
Assert-TrustedLocation (Split-Path -Parent $OutputDirectory) @() $trustedSids
if (Test-Path -LiteralPath $OutputDirectory) { throw 'OutputDirectory must not already exist; reports are never overwritten.' }
$null = New-Item -ItemType Directory -Path $OutputDirectory
$reportAcl = [System.Security.AccessControl.DirectorySecurity]::new()
$reportAcl.SetAccessRuleProtection($true, $false)
foreach ($sid in @('S-1-5-18', 'S-1-5-32-544', $currentSid) | Sort-Object -Unique) {
    $reportAcl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
        [System.Security.Principal.SecurityIdentifier]::new($sid), 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
}
Set-Acl -LiteralPath $OutputDirectory -AclObject $reportAcl
$findings = [System.Collections.Generic.List[object]]::new()
$coverage = [System.Collections.Generic.List[object]]::new()
$inventory = [ordered]@{}
$started = [datetime]::UtcNow
$script:activeSection = ''
$script:sectionState = 'Complete'
$script:sectionCount = 0

function Add-Finding {
    param([string]$Rule, [string]$Location, [string]$Evidence, [string]$Severity = 'Warning',
        [string]$TimeUtc = '', [string]$Indicator = '', [string]$SourceId = '')
    if ($Evidence.Length -gt 8192) {
        $Evidence = $Evidence.Substring(0, 8192) + " [truncated; $($Evidence.Length) characters]"
    }
    $findings.Add([pscustomobject][ordered]@{
        Severity = $Severity; Rule = $Rule; Section = $script:activeSection
        TimeUtc = $TimeUtc; Location = $Location; Indicator = $Indicator
        SourceId = $SourceId; Evidence = $Evidence
    })
    Write-Host "[$Severity] $Rule - $Location"
}

function Add-Gap {
    param([string]$Location, [string]$Message)
    $script:sectionState = 'Partial'
    Add-Finding -Rule 'COVERAGE-GAP' -Location $Location -Evidence $Message -Severity 'Warning'
}

function Invoke-Section {
    param([string]$Name, [scriptblock]$Action)
    $script:activeSection = $Name
    $script:sectionState = 'Complete'
    $script:sectionCount = 0
    Write-Host "`n=== $Name ==="
    try { & $Action }
    catch {
        $script:sectionState = 'Partial'
        Add-Finding -Rule 'CHECK-ERROR' -Location $Name -Evidence $_.Exception.Message -Severity 'Error'
    }
    $coverage.Add([pscustomobject]@{ Section = $Name; Status = $script:sectionState; Examined = $script:sectionCount })
}

function Get-EvidenceFile {
    param([string]$Root, [int]$Limit)
    $reason = Get-UnsafeDirectoryReason $Root
    if ($reason) {
        Add-Gap $Root $reason
        return
    }
    $pending = [System.Collections.Generic.Stack[string]]::new()
    $pending.Push($Root)
    $count = 0
    while ($pending.Count -gt 0) {
        $directory = $pending.Pop()
        try {
            $item = Get-Item -LiteralPath $directory -Force
            if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                Add-Gap $directory 'Reparse-point directory skipped.'
                continue
            }
            Get-ChildItem -LiteralPath $directory -Force | ForEach-Object {
                if ($_.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                    Add-Gap $_.FullName 'Reparse point skipped.'
                }
                elseif ($_.PSIsContainer) { $pending.Push($_.FullName) }
                else { $_ }
            } | ForEach-Object {
                $count++
                if ($count -le $Limit) { $_ }
            }
            if ($count -gt $Limit) {
                Add-Gap $Root "File enumeration stopped at limit $Limit; remaining files not examined."
                return
            }
        }
        catch { Add-Gap $directory $_.Exception.Message }
    }
}

function Read-LocalXml {
    param([string]$Path)
    $settings = [System.Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $reader = [System.Xml.XmlReader]::Create($Path, $settings)
    try {
        $document = [System.Xml.XmlDocument]::new()
        $document.XmlResolver = $null
        $document.Load($reader)
        return ,$document
    }
    finally { $reader.Dispose() }
}

function Find-TextIoc {
    param([string]$Text, [string]$Location, [string]$TimeUtc = '')
    foreach ($ioc in @(Find-NemesTextIndicator -Text $Text -Indicators $indicators)) {
        Add-Finding 'REPORTED-INDICATOR' $Location $Text -TimeUtc $TimeUtc -Indicator $ioc.value -SourceId $ioc.source_id
    }
}

function Read-EventSource {
    param([string]$LogName, [int[]]$Ids, [string[]]$OnlyImages)
    try {
        $log = Get-WinEvent -ListLog $LogName
        if (-not $log.IsEnabled) { Add-Gap $LogName 'Event channel is disabled.'; return }
        $oldest = Get-WinEvent -LogName $LogName -Oldest -MaxEvents 1
        if ($oldest.TimeCreated.ToUniversalTime() -gt $Since) {
            Add-Gap $LogName "Oldest retained event is $($oldest.TimeCreated.ToUniversalTime().ToString('o')); earlier coverage unavailable."
        }
    }
    catch { Add-Gap $LogName $_.Exception.Message; return }
    $query = @{ FilterHashtable = @{ LogName = $LogName; Id = $Ids; StartTime = $Since; EndTime = $Until } }
    if ($OnlyImages) {
        # Event log XPath supports only equality on event data, so exact image paths are listed.
        $timeFilter = "TimeCreated[@SystemTime>='$($Since.ToString('o'))' and @SystemTime<='$($Until.ToString('o'))']"
        $idFilter = ($Ids | ForEach-Object { "EventID=$_" }) -join ' or '
        $imageFilter = ($OnlyImages | ForEach-Object { "Data[@Name='Image']='$($_.Replace("'", ''))'" }) -join ' or '
        $query = @{ LogName = $LogName; FilterXPath = "*[System[($idFilter) and $timeFilter]] and *[EventData[$imageFilter]]" }
    }
    $readErrors = @()
    Get-WinEvent @query -MaxEvents ($MaxEventsPerLog + 1) -ErrorAction SilentlyContinue -ErrorVariable readErrors |
        ForEach-Object {
            $script:sectionCount++
            if ($script:sectionCount -le $MaxEventsPerLog) {
                $event = $_
                $data = ConvertFrom-NemesEventXml $event.ToXml()
                $location = "$LogName/$($event.RecordId)"
                $time = $event.TimeCreated.ToUniversalTime().ToString('o')
                if ($event.Id -eq 1 -or $event.Id -eq 4688) {
                    if ($event.Id -eq 1) {
                        $image = [string]$data['Image']; $parent = [string]$data['ParentImage']
                    }
                    else {
                        $image = [string]$data['NewProcessName']; $parent = [string]$data['ParentProcessName']
                    }
                    $command = [string]$data['CommandLine']
                    foreach ($rule in @(Test-NemesProcess $image $parent $command)) {
                        $severity = if ($rule -in @('RANSOMWARE-MSBUILD-DEVICEHEALTH', 'IIS-MSBUILD-CHILD', 'IIS-POWERSHELL-CLOUDFLARE-TXT', 'IIS-SECOND-STAGE-WIN-EXE', 'PROCESS-ARTEX-ECHO', 'PROCESS-TEMP-TDGATE-PIVOT')) { 'High' } else { 'Warning' }
                        $sourceId = if ($rule -eq 'PHOENIX-XMRIG-PROCESS') { 'unit42' }
                            elseif ($rule -eq 'IIS-NOTEPAD-CHILD') { 'sophos-ransomware' }
                            elseif ($rule -eq 'IIS-POWERSHELL-CLOUDFLARE-TXT') { 'huntress' }
                            elseif ($rule -eq 'IIS-SECOND-STAGE-WIN-EXE') { 'field-effect-evolved' }
                            elseif ($rule -eq 'IIS-COMPLETION-MARKER') { 'sentinelone;field-effect;talos' }
                            else { 'unit42;huntress;rapid7;field-effect' }
                        Add-Finding $rule $location "Image=$image Parent=$parent CommandLine=$command" -Severity $severity -TimeUtc $time -SourceId $sourceId
                    }
                    Find-TextIoc "$image $command" $location $time
                }
                elseif ($event.Id -eq 4663) {
                    if ($data['ProcessName'] -match '(?i)\\w3wp\.exe$' -and
                        $data['ObjectName'] -match '(?i)\\winsxs\\.*\\default\.aspx$') {
                        $evidence = "Process=$($data['ProcessName']) Object=$($data['ObjectName']) AccessList=$($data['AccessList']) AccessMask=$($data['AccessMask'])"
                        if ($data['ObjectName'] -match '(?i)aspnet_webadmin' -and
                            $data['AccessList'] -match '%%4416(?!\d)') {
                            Add-Finding 'IIS-WINSXS-WEBADMIN-READ' $location "$evidence; access alone does not establish exploitation" -Severity 'High' -TimeUtc $time -SourceId 'huntress-sigma'
                        }
                        else {
                            Add-Finding 'IIS-WINSXS-ACCESS' $location $evidence -TimeUtc $time -SourceId 'field-effect'
                        }
                    }
                }
                elseif ($event.Id -eq 1001 -and $LogName -eq 'System') {
                    $text = ($data.Values | ForEach-Object { [string]$_ }) -join ' '
                    if ($text -match '(?i)\b0x0{0,8}(3b|12e)\b') {
                        Add-Finding 'IIS2BLEED-BUGCHECK' $location "Bugcheck consistent with the IIS2Bleed crash path; many other causes exist. $text" -TimeUtc $time -SourceId 'iis2bleed;equixly'
                    }
                }
                elseif ($event.Id -eq 7) {
                    $loaded = [string]$data['ImageLoaded']
                    $load = Test-NemesImageLoad ([string]$data['Image']) $loaded
                    if ($load -and $load.Kind -eq 'AppWeb') {
                        # Ordinary compilation loads App_Web assemblies; keep them only to confirm .compiled hits.
                        $key = $load.Assembly.ToLowerInvariant()
                        if (-not $script:AppWebLoads.ContainsKey($key)) { $script:AppWebLoads[$key] = [System.Collections.Generic.List[string]]::new() }
                        $script:AppWebLoads[$key].Add("$time $location")
                    }
                    elseif ($load -and $load.Kind -eq 'ReportedDllLoad') {
                        Add-Finding 'POSSIBLE-MCBUILDER-DLL-SIDELOAD' $location "Image=$($data['Image']) ImageLoaded=$loaded; reported sample, validate DLL signature and provenance" -TimeUtc $time -SourceId 'huntress'
                    }
                    elseif ($load -and $load.Kind -eq 'AspNetCacheDll') {
                        Add-Finding 'ASPNET-CACHE-DLL-LOAD' $location "Image=$($data['Image']) ImageLoaded=$loaded; correlate with preStartInitList.web changes and worker startup" -TimeUtc $time -SourceId 'unit42'
                    }
                    elseif ($load) {
                        Add-Finding 'IIS-STAGING-MODULE-LOAD' $location "Image=$($data['Image']) ImageLoaded=$loaded Signed=$($data['Signed']) Signature=$($data['Signature']) Hashes=$($data['Hashes'])" -TimeUtc $time -SourceId 'elastic-posthunt'
                    }
                    Find-TextIoc "$loaded $($data['Hashes'])" $location $time
                }
                else {
                    $text = ($data.Values | ForEach-Object { [string]$_ }) -join ' '
                    Find-TextIoc $text $location $time
                    if ($event.Id -eq 3 -and ([string]$data['Image']) -match '(?i)[\\/]ASPNET_Cache[\\/]iisexpress_worker\.exe$' -and
                        [string]$data['DestinationPort'] -in @('80', '443', '3000')) {
                        Add-Finding 'PHOENIX-XMRIG-NETWORK' $location "Image=$($data['Image']) DestinationIp=$($data['DestinationIp']) DestinationPort=$($data['DestinationPort']); validate process and destination" -TimeUtc $time -SourceId 'unit42'
                    }
                    if ($event.Id -eq 11 -and (Test-NemesFieldEffectWebshellPath ([string]$data['TargetFilename']))) {
                        Add-Finding 'SYSMON-FIELDEFFECT-WEBSHELL' $location "TargetFilename=$($data['TargetFilename'])" -TimeUtc $time -SourceId 'field-effect'
                    }
                    if ($event.Id -eq 11 -and (Test-NemesSentinelOneWebshellName ([System.IO.Path]::GetFileName([string]$data['TargetFilename'])))) {
                        Add-Finding 'SYSMON-SENTINELONE-WEBSHELL' $location "TargetFilename=$($data['TargetFilename']); validate application ownership" -TimeUtc $time -SourceId 'sentinelone'
                    }
                    if ($event.Id -eq 11 -and [string]$data['TargetFilename'] -match '(?i)[\\/]Temp[\\/]kh_(of|ef)[^\\/]*$') {
                        Add-Finding 'SYSMON-FIELDEFFECT-TEMP-OUTPUT' $location "TargetFilename=$($data['TargetFilename']); correlate with IIS process ancestry" -TimeUtc $time -SourceId 'field-effect'
                    }
                    if ($event.Id -eq 11 -and (Test-NemesExfilStagingFile ([string]$data['TargetFilename']))) {
                        Add-Finding 'SYSMON-HARFANGLAB-EXFIL-STAGING' $location "TargetFilename=$($data['TargetFilename']); correlate creator ancestry and the incident timeline" -TimeUtc $time -SourceId 'harfanglab'
                    }
                    if ($event.Id -eq 11 -and
                        (Test-NemesTemporaryArtifact ([string]$data['Image']) ([string]$data['TargetFilename']))) {
                        Add-Finding 'SYSMON-REPORTED-TEMP-ARTIFACT' $location "Image=$($data['Image']) TargetFilename=$($data['TargetFilename'])" -TimeUtc $time -SourceId 'ahnlab;cognna'
                    }
                    if ($event.Id -eq 11 -and
                        (Test-NemesReportedWebRootWrite ([string]$data['Image']) ([string]$data['TargetFilename']))) {
                        Add-Finding 'SYSMON-IIS-WEBROOT-PROBE-ARTIFACT' $location "Image=$($data['Image']) TargetFilename=$($data['TargetFilename']); correlate with the request and process chain" -TimeUtc $time -Severity 'High' -SourceId 'harfanglab'
                    }
                    if ($event.Id -eq 11 -and
                        [string]$data['TargetFilename'] -ieq 'C:\Windows\Temp\svchost.exe') {
                        Add-Finding 'SYSMON-TEMP-SVCHOST-CREATION' $location "Image=$($data['Image']) TargetFilename=$($data['TargetFilename']); correlate with process execution and outbound network events" -TimeUtc $time -Severity 'High' -SourceId 'datadog-security-labs'
                    }
                    if ($event.Id -eq 11 -and
                        [string]$data['TargetFilename'] -match '(?i)(Temporary ASP\.NET Files|ASPNET_Cache)[\\/]' -and
                        [System.IO.Path]::GetFileName([string]$data['TargetFilename']) -ieq 'preStartInitList.web') {
                        Add-Finding 'ASPNET-STARTUP-REGISTRATION-CHANGE' $location "TargetFilename=$($data['TargetFilename']); correlate registered and loaded assemblies" -TimeUtc $time -SourceId 'unit42'
                    }
                    $taskContent = if ($event.Id -eq 4702) { [string]$data['TaskContentNew'] } else { [string]$data['TaskContent'] }
                    if ($event.Id -in @(4698, 4702) -and (Test-NemesTaskEvent $event.Id ([string]$data['TaskName']) $taskContent)) {
                        Add-Finding 'TASK-UPDATEINTEGRITY-DATACHECK' $location "TaskName=$($data['TaskName']) TaskContent references datacheck.js; possible Pikabot activity is unconfirmed" -TimeUtc $time -SourceId 'huntress'
                    }
                    if (Test-NemesReportedWormTask $event.Id ([string]$data['TaskName']) $taskContent) {
                        $wormSource = if ([string]$data['TaskName'] -match '(?i)(^|[\\/])WinDefendUpdate$') { 'previdian-mining-worm' } else { 'withsecure-labs' }
                        Add-Finding 'TASK-REPORTED-WORM-ACTION' $location "TaskName=$($data['TaskName']); task action references reported Windows Temp artifact; validate task owner and authorized activity" -TimeUtc $time -SourceId $wormSource
                    }
                    if ($event.Id -in @(4698, 4702) -and (Test-NemesAutohuntTaskName ([string]$data['TaskName']))) {
                        Add-Finding 'TASK-AUTOHUNT-WINDEFUPD' $location "TaskName=$($data['TaskName']); verify SYSTEM context and task action" -TimeUtc $time -SourceId 'microsoft-security-research'
                    }
                    if ($event.Id -in @(4698, 4702) -and (Test-NemesReportedTaskName ([string]$data['TaskName']))) {
                        Add-Finding 'TASK-REPORTED-ARTEX-NAME' $location "TaskName=$($data['TaskName']); verify task owner, action and legitimate update policy" -TimeUtc $time -SourceId 'sentinelone;field-effect'
                    }
                    if ($event.Id -in @(4698, 4702) -and (Test-NemesEdgeUpdateTask ([string]$data['TaskName']) $taskContent)) {
                        Add-Finding 'TASK-EDGEUPDATE-RUN-CMD' $location "TaskName=$($data['TaskName']) TaskContent references run.cmd; verify Edge update ownership and action" -TimeUtc $time -Severity 'High' -SourceId 'sophos-ransomware'
                    }
                    if ($event.Id -in @(4720, 4732) -and (Test-NemesAccountEvent $event.Id ([string]$data['TargetUserName']) ([string]$data['MemberName']))) {
                        Add-Finding 'ACCOUNT-NMSADM' $location "TargetUserName=$($data['TargetUserName']) MemberName=$($data['MemberName']); verify group membership and authorized accounts" -TimeUtc $time -SourceId 'unit42'
                    }
                    if ($LogName -eq 'Microsoft-Windows-Windows Defender/Operational' -and $event.Id -in @(1116, 1117)) {
                        $detection = Test-NemesDefenderDetection ([string]$data['Threat Name']) ([string]$data['Threat ID'])
                        if ($detection) {
                            Add-Finding $detection.Rule $location "ThreatName=$($data['Threat Name']) ThreatID=$($data['Threat ID']) Vulnerability=$($detection.Vulnerability)" -Severity 'High' -TimeUtc $time -SourceId $detection.SourceId
                        }
                    }
                    if ($LogName -eq 'Microsoft-Windows-Windows Defender/Operational' -and $event.Id -eq 5007 -and
                        (Test-NemesDefenderExclusionChange ([string]$data['New Value']))) {
                        Add-Finding 'DEFENDER-NETSVC-EXCLUSION-CHANGE' $location "NewValue=$($data['New Value'])" -Severity 'High' -TimeUtc $time -SourceId 'huntress'
                    }
                    if ($event.Id -eq 4104 -and $text -match '(?i)(machineKey|AutoGenKeys)' -and
                        $text -match '(?i)(findstr|reg\s+query|Get-ItemProperty)') {
                        Add-Finding 'SCRIPT-KEY-DISCOVERY' $location $text -TimeUtc $time -SourceId 'rapid7'
                    }
                    # Injected code runs before ASP.NET throws this error, so it does not mean the attempt failed.
                    if ($event.Id -eq 1309 -and $text -match '(?i)leading \.\. to exit above the top directory') {
                        Add-Finding 'ASPNET-1309-TRAVERSAL' $location $text -TimeUtc $time -SourceId 'coralogix'
                    }
                    if ($event.Id -in @(4698, 4699) -and (Test-NemesDeviceHealthTask $event.Id ([string]$data['TaskName']) $taskContent)) {
                        Add-Finding 'TASK-DEVICEHEALTH-RANSOMWARE' $location $text -Severity 'High' -TimeUtc $time -SourceId 'huntress'
                    }
                    foreach ($rule in @(Test-NemesRequest $text)) {
                        if ($event.Id -eq 1309) {
                            $sourceId = if ($rule -eq 'IIS-REQUEST-ASPWEBADMIN-UNICODE') { 'reversinglabs;ncsc-nl-nemesiis' } else { 'coralogix;corelight' }
                            Add-Finding $rule $location $text -TimeUtc $time -SourceId $sourceId
                        }
                    }
                }
            }
        }
    if ($script:sectionCount -gt $MaxEventsPerLog) {
        Add-Gap $LogName "Newest $MaxEventsPerLog matching events processed; older matching events omitted. Narrow the window or raise MaxEventsPerLog."
    }
    foreach ($readError in @($readErrors)) {
        # Windows PowerShell 5.1 can leave non-ErrorRecord entries (including $null) in an error variable.
        if ($readError -is [System.Management.Automation.ErrorRecord]) {
            $errorId = [string]$readError.FullyQualifiedErrorId
            $message = [string]$readError.Exception.Message
        }
        elseif ($readError -is [System.Exception]) {
            $errorId = ''
            $message = [string]$readError.Message
        }
        else { continue }
        if ($errorId -like 'NoMatchingEventsFound*' -or $message -like 'No events were found*') { continue }
        Add-Gap $LogName $message
    }
    Add-Gap $LogName 'Channel readability is not audit coverage: process command lines, Sysmon event selection, script-block logging and file SACLs must have been enabled before activity.'
}

$discoveredWeb = [System.Collections.Generic.List[string]]::new()
$script:AppWebLoads = @{}
$explicitMachineKeys = [System.Collections.Generic.List[string]]::new()
$formsAuthConfigs = [System.Collections.Generic.List[string]]::new()
$anonymousDenyConfigs = [System.Collections.Generic.List[string]]::new()
$discoveredLogs = [System.Collections.Generic.List[string]]::new()
$discoveredLogs.Add((Join-Path $env:SystemDrive 'inetpub\logs\LogFiles'))
# Many exploit attempts are rejected by HTTP.sys and only appear in HTTPERR.
$discoveredLogs.Add((Join-Path $env:windir 'System32\LogFiles\HTTPERR'))

Invoke-Section 'Host and IIS inventory' {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Add-Gap 'Privileges' 'Not elevated; Security logs and some files may be inaccessible. Re-run as administrator if authorized.'
    }
    $inventory['OS'] = Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber, LastBootUpTime
    try { $inventory['Updates'] = @(Get-HotFix | Select-Object HotFixID, InstalledOn) }
    catch { Add-Gap 'Hotfix inventory' $_.Exception.Message }
    $inventory['PatchAssessment'] = 'Not determined. Hotfix inventory does not establish .NET fix applicability, supersedence or effective reboot state.'
    $config = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
    if (-not (Test-Path -LiteralPath $config)) {
        Add-Gap $config 'IIS configuration unavailable; supply explicit WebRoot and IisLogPath values.'
    }
    else {
        $xml = Read-LocalXml $config
        foreach ($node in $xml.SelectNodes('/configuration/system.applicationHost/sites/site/application/virtualDirectory')) {
            $path = [Environment]::ExpandEnvironmentVariables($node.GetAttribute('physicalPath'))
            if ($path -match '^[a-zA-Z]:\\') { $discoveredWeb.Add($path) }
            else { Add-Gap $path 'Non-local or unresolved web root not automatically scanned; collect separately.' }
        }
        $logNodes = $xml.SelectNodes('/configuration/system.applicationHost/sites/site/logFile | /configuration/system.applicationHost/sites/siteDefaults/logFile | /configuration/system.applicationHost/log/centralW3CLogFile')
        foreach ($node in $logNodes) {
            $path = [Environment]::ExpandEnvironmentVariables($node.GetAttribute('directory'))
            if ($path) { $discoveredLogs.Add($path) }
        }
        $inventory['ApplicationPools'] = @($xml.SelectNodes('/configuration/system.applicationHost/applicationPools/add') |
            ForEach-Object { [pscustomobject]@{ Name = $_.GetAttribute('name'); Runtime = $_.GetAttribute('managedRuntimeVersion') } })
        $inventory['GlobalModules'] = @($xml.SelectNodes('/configuration/system.webServer/globalModules/add') |
            ForEach-Object { [pscustomobject]@{ Name = $_.GetAttribute('name'); Image = $_.GetAttribute('image') } })
    }
    $script:sectionCount = 1
}

Invoke-Section 'Current processes and TCP connections' {
    $processes = @(Get-CimInstance Win32_Process)
    $byId = @{}
    foreach ($process in $processes) { $byId[[int]$process.ProcessId] = $process }
    foreach ($process in $processes) {
        $script:sectionCount++
        $parentName = ''
        if ($byId.ContainsKey([int]$process.ParentProcessId)) {
            $parent = $byId[[int]$process.ParentProcessId]
            if ($parent.CreationDate -le $process.CreationDate) { $parentName = $parent.Name }
        }
        foreach ($rule in @(Test-NemesProcess ([string]$process.Name) $parentName ([string]$process.CommandLine))) {
            $severity = if ($rule -in @('RANSOMWARE-MSBUILD-DEVICEHEALTH', 'IIS-MSBUILD-CHILD', 'IIS-POWERSHELL-CLOUDFLARE-TXT', 'PROCESS-ARTEX-ECHO', 'PROCESS-TEMP-TDGATE-PIVOT')) { 'High' } else { 'Warning' }
            $sourceId = if ($rule -eq 'PHOENIX-XMRIG-PROCESS') { 'unit42' }
                elseif ($rule -eq 'IIS-NOTEPAD-CHILD') { 'sophos-ransomware' }
                elseif ($rule -eq 'IIS-POWERSHELL-CLOUDFLARE-TXT') { 'huntress' }
                elseif ($rule -eq 'IIS-COMPLETION-MARKER') { 'sentinelone;field-effect;talos' }
                else { 'unit42;huntress;field-effect' }
            Add-Finding $rule "PID $($process.ProcessId)" "Image=$($process.ExecutablePath) Parent=$parentName CommandLine=$($process.CommandLine)" -Severity $severity -SourceId $sourceId
        }
        Find-TextIoc ([string]$process.CommandLine) "PID $($process.ProcessId)"
    }
    $inventory['IisWorkers'] = @($processes | Where-Object Name -eq 'w3wp.exe' | Select-Object ProcessId, ParentProcessId, CreationDate, ExecutablePath)
    foreach ($connection in @(Get-NetTCPConnection)) {
        $ip = $connection.RemoteAddress -replace '^::ffff:', ''
        foreach ($ioc in @($indicators | Where-Object { $_.type -eq 'ipv4' -and $_.value -eq $ip })) {
            Add-Finding 'TCP-REPORTED-IP' "PID $($connection.OwningProcess)" "$($connection.LocalAddress):$($connection.LocalPort) -> $ip`:$($connection.RemotePort) State=$($connection.State)" -Indicator $ioc.value -SourceId $ioc.source_id
        }
        foreach ($ioc in @($indicators | Where-Object {
                    $_.type -eq 'ipv4_cidr' -and (Test-NemesIpv4InCidr $ip $_.value)
                })) {
            Add-Finding 'TCP-REPORTED-CIDR' "PID $($connection.OwningProcess)" "$($connection.LocalAddress):$($connection.LocalPort) -> $ip`:$($connection.RemotePort) State=$($connection.State); network-range correlation only" -Indicator $ioc.value -SourceId $ioc.source_id
        }
    }
}

Invoke-Section 'Security process file and task events' { Read-EventSource 'Security' @(4688, 4663, 4698, 4699, 4702, 4720, 4732) }
Invoke-Section 'Sysmon process network file and DNS events' { Read-EventSource 'Microsoft-Windows-Sysmon/Operational' @(1, 3, 11, 22) }
# Image loads are high-volume, so they get their own section and event cap.
Invoke-Section 'Sysmon image loads by IIS workers' {
    Read-EventSource 'Microsoft-Windows-Sysmon/Operational' @(7) -OnlyImages @(
        (Join-Path $env:windir 'System32\inetsrv\w3wp.exe'),
        (Join-Path $env:windir 'SysWOW64\inetsrv\w3wp.exe'))
    Read-EventSource 'Microsoft-Windows-Sysmon/Operational' @(7) -OnlyImages @(
        (Join-Path $env:windir 'Microsoft.NET\Framework\v4.0.30319\mcbuilder.exe'),
        (Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\mcbuilder.exe'))
}
Invoke-Section 'PowerShell script blocks' { Read-EventSource 'Microsoft-Windows-PowerShell/Operational' @(4104) }
Invoke-Section 'PowerShell Core script blocks' { Read-EventSource 'PowerShellCore/Operational' @(4104) }
Invoke-Section 'Microsoft Defender detections and configuration' { Read-EventSource 'Microsoft-Windows-Windows Defender/Operational' @(1116, 1117, 5007) }
Invoke-Section 'ASP.NET application errors' { Read-EventSource 'Application' @(1309) }
# IIS2Bleed can crash HTTP.sys with bugcheck 0x3B (or 0x12E with fragment caching); many other causes exist.
Invoke-Section 'Kernel bugchecks' { Read-EventSource 'System' @(1001) }

Invoke-Section 'IIS W3C logs' {
    $roots = @($discoveredLogs.ToArray()) + @($IisLogPath)
    foreach ($root in @($roots | Where-Object { $_ } | Sort-Object -Unique)) {
        foreach ($file in @(Get-EvidenceFile $root $MaxFilesPerRoot)) {
            if ($file.Extension -ine '.log') { continue }
            if ($file.Length -gt ($MaxLogMB * 1MB)) {
                Add-Gap $file.FullName "Log exceeds MaxLogMB=$MaxLogMB; skipped."
                continue
            }
            $script:sectionCount++
            try {
                Read-NemesW3CLog $file.FullName $Since $Until $indicators | ForEach-Object {
                    if ($_.Kind -eq 'Gap') { Add-Gap $file.FullName $_.Evidence }
                    else {
                        $severity = if ($_.PSObject.Properties['Severity']) { $_.Severity } else { 'Warning' }
                        Add-Finding $_.Rule "$($file.FullName):$($_.Line)" $_.Evidence -Severity $severity -TimeUtc $_.TimeUtc -Indicator $_.Indicator -SourceId $_.SourceId
                    }
                }
            }
            catch { Add-Gap $file.FullName $_.Exception.Message }
        }
    }
    if ($script:sectionCount -eq 0) { Add-Gap 'IIS logs' 'No readable .log files processed.' }
}

Invoke-Section 'File artifacts and optional SHA-256' {
    $webRoots = @(@($discoveredWeb.ToArray()) + @($WebRoot) | Where-Object { $_ } | Sort-Object -Unique)
    $deviceHealthRoots = @()
    $deviceHealthMarkers = @()
    if ($env:ProgramData) {
        try {
            $reason = Get-UnsafeDirectoryReason $env:ProgramData
            if ($reason) { Add-Gap $env:ProgramData $reason }
            else {
                $children = @(Get-ChildItem -LiteralPath $env:ProgramData -Force)
                $deviceHealthRoots = @($children | Where-Object {
                    $_.PSIsContainer -and $_.Name -match '^DeviceHealth_'
                } | ForEach-Object { $_.FullName })
                $deviceHealthMarkers = @($children | Where-Object {
                    -not $_.PSIsContainer -and $_.Name -match '^DeviceHealth_marker_.+\.txt$'
                })
            }
        }
        catch { Add-Gap $env:ProgramData $_.Exception.Message }
    }
    $artifactRoots = @(
        (Join-Path $env:windir 'Temp')
        (Join-Path $env:ProgramData 'netsvc')
        $env:PUBLIC
        (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup')
        (Join-Path $env:windir 'Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files')
        (Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files')
    ) + @($deviceHealthRoots) + @($ArtifactPath)
    foreach ($root in @(@($webRoots) + @($artifactRoots) | Where-Object { $_ } | Sort-Object -Unique)) {
        foreach ($file in Get-EvidenceFile $root $MaxFilesPerRoot) {
            $script:sectionCount++
            $rules = @(Get-NemesFileRule $file ($root -in $webRoots) $Since $indicators)
            foreach ($rule in $rules) {
                $severity = if ($rule.PSObject.Properties['Severity']) { $rule.Severity } else { 'Warning' }
                Add-Finding $rule.Rule $file.FullName "Size=$($file.Length) CreatedUtc=$($file.CreationTimeUtc.ToString('o')) ModifiedUtc=$($file.LastWriteTimeUtc.ToString('o'))" -Severity $severity -Indicator $rule.Indicator -SourceId $rule.SourceId
            }
            # web.config files are read as text to find non-standard extensions compiled as ASP.NET pages.
            if ($file.Name -ieq 'web.config' -and $root -in $webRoots) {
                if ($file.Length -gt 1MB) { Add-Gap $file.FullName 'web.config over 1 MiB; handler registrations not inspected.' }
                else {
                    try {
                        $stream = [System.IO.File]::Open($file.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read,
                            [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete)
                        try { $configText = [System.IO.StreamReader]::new($stream, $true).ReadToEnd() }
                        finally { $stream.Dispose() }
                        foreach ($extension in @(Get-NemesWebConfigPageExtension $configText)) {
                            Add-Finding 'WEBCONFIG-PAGE-EXTENSION' $file.FullName "Extension .$extension is compiled or handled as an ASP.NET page; ModifiedUtc=$($file.LastWriteTimeUtc.ToString('o'))" -Severity $(if ($extension -eq 'q7x') { 'High' } else { 'Warning' }) -Indicator ".$extension" -SourceId 'socradar'
                        }
                        # Key values are never read or reported; only whether an explicit key exists.
                        if (Test-NemesExplicitMachineKey $configText) { $explicitMachineKeys.Add($file.FullName) }
                        $forms = Get-NemesFormsAuthExposure $configText
                        if ($forms.Forms) { $formsAuthConfigs.Add($file.FullName) }
                        if ($forms.DenyAnonymous) { $anonymousDenyConfigs.Add($file.FullName) }
                    }
                    catch { Add-Gap $file.FullName $_.Exception.Message }
                }
            }
            if ($file.Name -match '(?i)^kh_(of|ef)' -and $file.FullName -match '(?i)[\\/]Temp[\\/]') {
                if ($file.Length -gt 1MB) {
                    Add-Gap $file.FullName 'Field Effect TEMP output over 1 MiB; KH-END content marker not inspected.'
                }
                else {
                    try {
                        $stream = [System.IO.File]::Open($file.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read,
                            [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete)
                        try { $content = [System.IO.StreamReader]::new($stream, [System.Text.Encoding]::UTF8).ReadToEnd() }
                        finally { $stream.Dispose() }
                        if (Test-NemesFileContentMarker $content) {
                            Add-Finding 'FILE-KH-END-MARKER' $file.FullName 'KH-END found in a reported kh_of/kh_ef TEMP artifact; correlate with IIS process ancestry' -TimeUtc $file.LastWriteTimeUtc.ToString('o') -SourceId 'field-effect'
                        }
                    }
                    catch { Add-Gap $file.FullName $_.Exception.Message }
                }
            }
            # .compiled records are small XML files; their content is matched as text and never executed.
            if ($file.Extension -ieq '.compiled' -and $file.FullName -match '(?i)\\Temporary ASP\.NET Files\\') {
                if ($file.Length -gt 1MB) { Add-Gap $file.FullName 'Compilation record over 1 MiB; content not inspected.' }
                else {
                    try {
                        $stream = [System.IO.File]::Open($file.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read,
                            [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete)
                        try { $content = [System.IO.StreamReader]::new($stream, [System.Text.Encoding]::UTF8).ReadToEnd() }
                        finally { $stream.Dispose() }
                        $record = Test-NemesCompiledRecord $content
                        if ($record) {
                            $apiText = if ($record.Apis.Count) { $record.Apis -join ', ' } else { 'none' }
                            $assemblyKey = ($record.Assembly -replace '(?i)\.dll$', '').ToLowerInvariant()
                            $loadText = if ($assemblyKey -and $script:AppWebLoads.ContainsKey($assemblyKey)) {
                                'LOADED by w3wp.exe (Sysmon 7): ' + ($script:AppWebLoads[$assemblyKey] -join '; ')
                            }
                            else { 'Load not observed (requires Sysmon 7 for w3wp.exe in the time window)' }
                            Add-Finding 'FILE-COMPILED-INJECTION' $file.FullName "VB directive breakout in cached virtualPath; APIs=$apiText; Assembly=$($record.Assembly); $loadText; CreatedUtc=$($file.CreationTimeUtc.ToString('o')); VirtualPath=$($record.VirtualPath)" -Severity 'High' -SourceId 'elastic-posthunt'
                        }
                    }
                    catch { Add-Gap $file.FullName $_.Exception.Message }
                }
            }
            if ($HashFiles) {
                if ($file.Length -gt ($MaxHashMB * 1MB)) {
                    Add-Gap $file.FullName "Not hashed: exceeds MaxHashMB=$MaxHashMB."
                    continue
                }
                try {
                    # Hashes are looked up in prebuilt tables; SHA-1 is computed only if the register has SHA-1 entries.
                    foreach ($algorithm in $hashAlgorithms) {
                        $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm $algorithm).Hash.ToLowerInvariant()
                        if (-not $hashLookup[$algorithm].ContainsKey($hash)) { continue }
                        foreach ($ioc in $hashLookup[$algorithm][$hash]) {
                            $severity = if ($ioc.confidence -eq 'reported-malicious') { 'High' } else { 'Warning' }
                            Add-Finding "FILE-$algorithm" $file.FullName $ioc.context $severity -Indicator $hash -SourceId $ioc.source_id
                        }
                    }
                }
                catch { Add-Gap $file.FullName $_.Exception.Message }
            }
        }
    }
    foreach ($file in @($deviceHealthMarkers)) {
        $script:sectionCount++
        foreach ($rule in @(Get-NemesFileRule $file $false $Since $indicators)) {
            $severity = if ($rule.PSObject.Properties['Severity']) { $rule.Severity } else { 'Warning' }
            Add-Finding $rule.Rule $file.FullName "Size=$($file.Length) CreatedUtc=$($file.CreationTimeUtc.ToString('o')) ModifiedUtc=$($file.LastWriteTimeUtc.ToString('o'))" -Severity $severity -Indicator $rule.Indicator -SourceId $rule.SourceId
        }
    }
    # Exact paths are also checked outside recursive roots, independently of timestamps.
    foreach ($ioc in @($indicators | Where-Object type -eq 'filepath')) {
        $reason = Get-UnsafeDirectoryReason (Split-Path -Parent $ioc.value)
        if ($reason) {
            if ($reason -notlike 'Directory missing*') { Add-Gap $ioc.value $reason }
            continue
        }
        try { $attributes = [System.IO.File]::GetAttributes($ioc.value) }
        catch [System.IO.FileNotFoundException], [System.IO.DirectoryNotFoundException] { continue }
        catch { Add-Gap $ioc.value $_.Exception.Message; continue }
        if (-not ($attributes -band [System.IO.FileAttributes]::Directory)) {
            Add-Finding 'FILE-REPORTED-PATH' $ioc.value 'Reported artifact path exists; correlate hash and timeline.' -Indicator $ioc.value -SourceId $ioc.source_id
        }
    }
    $inventory['ExplicitMachineKeyConfigs'] = @($explicitMachineKeys)
    if ($explicitMachineKeys.Count) {
        Write-Host "Explicit machineKey in $($explicitMachineKeys.Count) web.config file(s): rotate after patching (NemesIIS and IIS2Bleed can expose it)."
    }
    if (-not $HashFiles) { Add-Gap 'File hashes' 'File hashing not requested. Use -HashFiles for bounded SHA-256 and SHA-1 hashing of all enumerated files regardless of timestamps.' }
    Add-Gap 'File coverage' 'Only selected roots scanned; app-pool profile temp directories, System32, Temporary ASP.NET Files and other volumes require explicit ArtifactPath. Timestamps may be forged. No content or memory inspection.'
}

Invoke-Section 'IIS2Bleed exposure (CVE-2026-145705)' {
    # Read-only inventory: HTTP.sys protocol settings that the published IIS2Bleed chain depends on.
    $key = 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
    $values = [ordered]@{}
    if (Test-Path -LiteralPath $key) {
        $parameters = Get-ItemProperty -LiteralPath $key
        foreach ($name in 'EnableHttp2Tls', 'EnableHttp2Cleartext', 'EnableHttp3') {
            $property = $parameters.PSObject.Properties[$name]
            $values[$name] = if ($property) { $property.Value } else { 'not set (OS default)' }
        }
    }
    $script:sectionCount = 1
    $inventory['Iis2BleedHttpSys'] = $values
    $inventory['Iis2BleedAssessment'] = 'Exposure context only. HTTP/2 is enabled by default for HTTPS on IIS 10. Patch status is not determined; the fix is the December 2026 Windows security update, separate from the .NET update for NemesIIS.'
}

Invoke-Section 'CVE-2026-105519 exposure' {
    # Read-only inventory built from web.config files read in the file-artifact section.
    $script:sectionCount = 1
    $inventory['Cve105519FormsAuthConfigs'] = @($formsAuthConfigs)
    $inventory['Cve105519AnonymousDenyConfigs'] = @($anonymousDenyConfigs)
    $inventory['Cve105519Assessment'] = 'Exposure context only. Applications using Forms authentication with configuration-based deny rules are in scope. Patch status is not determined; the fix is the out-of-band Windows update of 10 December 2026.'
    if ($formsAuthConfigs.Count -and $anonymousDenyConfigs.Count) {
        Write-Host "Forms authentication ($($formsAuthConfigs.Count)) and anonymous deny rules ($($anonymousDenyConfigs.Count)) found: CVE-2026-105519 preconditions present; confirm the out-of-band update."
    }
}

Invoke-Section 'Scheduled tasks' {
    foreach ($task in @(Get-ScheduledTask)) {
        $script:sectionCount++
        $actions = ($task.Actions | ForEach-Object {
            foreach ($name in 'Execute', 'Arguments', 'ClassId', 'Data', 'WorkingDirectory') {
                $property = $_.PSObject.Properties[$name]
                if ($property -and $property.Value) { "$name=$($property.Value)" }
            }
        }) -join '; '
        foreach ($ioc in @($indicators | Where-Object { $_.type -eq 'task' -and $_.value -eq $task.TaskName })) {
            Add-Finding 'TASK-REPORTED-NAME' "$($task.TaskPath)$($task.TaskName)" $actions -SourceId $ioc.source_id
        }
        if ($task.TaskPath -match '(?i)^\\Microsoft\\Windows\\DeviceHealth\\') {
            Add-Finding 'TASK-DEVICEHEALTH-RANSOMWARE' "$($task.TaskPath)$($task.TaskName)" $actions -Severity 'High' -SourceId 'huntress'
        }
        Find-TextIoc $actions "Task $($task.TaskPath)$($task.TaskName)"
    }
}

Invoke-Section 'Reported Windows mutexes' {
    foreach ($ioc in @($indicators | Where-Object type -eq 'mutex')) {
        $script:sectionCount++
        if ($ioc.value -notmatch '^(?i)Global\\') {
            Add-Gap $ioc.value 'Unqualified mutex name is checked only in the collector session; objects in other sessions or namespaces may be missed.'
        }
        $mutex = $null
        try {
            if ([System.Threading.Mutex]::TryOpenExisting($ioc.value, [ref]$mutex)) {
                $severity = if ($ioc.confidence -eq 'reported-malicious') { 'High' } else { 'Warning' }
                Add-Finding 'MUTEX-REPORTED-NAME' $ioc.value 'Named mutex exists; active process identity and timing were not collected.' -Severity $severity -Indicator $ioc.value -SourceId $ioc.source_id
            }
        }
        catch { Add-Gap $ioc.value $_.Exception.Message }
        finally { if ($mutex) { $mutex.Dispose() } }
    }
}

Invoke-Section 'Services' {
    foreach ($service in @(Get-CimInstance Win32_Service)) {
        $script:sectionCount++
        Find-TextIoc ([string]$service.PathName) "Service $($service.Name)"
        if ($service.PathName -match '(?i)(\\temp\\svchost\.exe|\\programdata\\winsvc\.exe|\\netsvc\\)') {
            Add-Finding 'SERVICE-ARTIFACT-PIVOT' $service.Name $service.PathName -SourceId 'huntress;field-effect'
        }
    }
}

Invoke-Section 'Run keys in loaded registry hives' {
    $runKeys = @('Registry::HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run',
        'Registry::HKEY_LOCAL_MACHINE\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run')
    foreach ($hive in @(Get-ChildItem 'Registry::HKEY_USERS')) {
        $runKeys += "$($hive.PSPath)\Software\Microsoft\Windows\CurrentVersion\Run"
    }
    foreach ($key in $runKeys) {
        if (Test-Path -LiteralPath $key) {
            $script:sectionCount++
            $values = Get-ItemProperty -LiteralPath $key
            foreach ($property in $values.PSObject.Properties) {
                if ($property.Name -eq 'WinComponent') {
                    Add-Finding 'RUN-REPORTED-VALUE' $key ([string]$property.Value) -SourceId 'field-effect'
                }
                elseif ($property.Name -notmatch '^PS') { Find-TextIoc ([string]$property.Value) $key }
            }
        }
    }
    Add-Gap 'Registry' 'Only HKLM and currently loaded HKEY_USERS hives examined; unloaded user hives are not mounted.'
}

Invoke-Section 'Local accounts' {
    # Acronis reports backdoor administrators named svc32 and svc_iis followed by six hex characters.
    # Domain controllers have no local account database, so Get-LocalUser fails there.
    try { $localUsers = @(Get-LocalUser -ErrorAction Stop) }
    catch {
        Add-Gap 'Local accounts' "Local accounts not enumerated (expected on domain controllers): $($_.Exception.Message)"
        return
    }
    foreach ($user in $localUsers) {
        $script:sectionCount++
        if ($user.Name -match '^(?i:svc32|svc_iis[0-9a-f]{6})$') {
            Add-Finding 'ACCOUNT-REPORTED-NAME' "Local user $($user.Name)" "Enabled=$($user.Enabled) LastLogon=$($user.LastLogon) PasswordLastSet=$($user.PasswordLastSet) SID=$($user.SID)" -SourceId 'acronis'
        }
        if ($user.Name -ieq 'nmsadm') {
            Add-Finding 'ACCOUNT-REPORTED-NAME' "Local user $($user.Name)" "Enabled=$($user.Enabled) LastLogon=$($user.LastLogon) PasswordLastSet=$($user.PasswordLastSet) SID=$($user.SID)" -SourceId 'unit42'
        }
    }
    Add-Gap 'Local accounts' 'Only reported account names checked; Administrators group membership and domain accounts are not reviewed.'
}

Invoke-Section 'Defender exclusions' {
    try {
        $preference = Get-MpPreference
        $script:sectionCount = 1
        $inventory['DefenderExclusionPaths'] = @($preference.ExclusionPath)
        foreach ($path in @($preference.ExclusionPath)) {
            if ($path -match '(?i)\\programdata\\netsvc(\\|$)') {
                Add-Finding 'DEFENDER-MINER-EXCLUSION' $path 'Reported miner directory excluded from Defender.' -SourceId 'huntress'
            }
        }
    }
    catch { Add-Gap 'Defender preferences' $_.Exception.Message }
}

$summary = [ordered]@{
    Tool = 'NemesIIS Threat Hunt Helper'; Version = '1.20'; Computer = $env:COMPUTERNAME
    IndicatorRegisterSha256 = (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot 'indicators\iocs.csv') -Algorithm SHA256).Hash
    StartedUtc = $started.ToString('o'); FinishedUtc = [datetime]::UtcNow.ToString('o')
    SinceUtc = $Since.ToString('o'); UntilUtc = $Until.ToString('o')
    FindingCount = @($findings | Where-Object Rule -notin @('COVERAGE-GAP', 'CHECK-ERROR')).Count
    GapCount = @($findings | Where-Object Rule -eq 'COVERAGE-GAP').Count
    ErrorCount = @($findings | Where-Object Severity -eq 'Error').Count
    Assessment = 'Leads only. No matches do not establish absence of compromise or patch compliance.'
    Coverage = $coverage.ToArray(); Inventory = $inventory; Findings = $findings.ToArray()
}
$summary | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath (Join-Path $OutputDirectory 'report.json') -Encoding UTF8
# CSV copies are neutralised against spreadsheet formulas; report.json keeps exact values.
if ($findings.Count -gt 0) {
    $findings | ConvertTo-NemesCsvSafeRecord |
        Export-Csv -LiteralPath (Join-Path $OutputDirectory 'findings.csv') -NoTypeInformation -Encoding UTF8
}
$coverage | ConvertTo-NemesCsvSafeRecord |
    Export-Csv -LiteralPath (Join-Path $OutputDirectory 'coverage.csv') -NoTypeInformation -Encoding UTF8
Write-Host "`nHunt summary: $($summary.FindingCount) leads; $($summary.GapCount) coverage gaps; $($summary.ErrorCount) errors."
Write-Host "Reports: $OutputDirectory"
Write-Host $summary.Assessment
if ($summary.ErrorCount -gt 0) { exit 2 }
if ($summary.GapCount -gt 0) { exit 1 }
exit 0
