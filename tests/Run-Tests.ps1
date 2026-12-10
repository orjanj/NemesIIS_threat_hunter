#requires -Version 5.1
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path $PSScriptRoot -Parent
$onWindows = [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT
Import-Module (Join-Path $root 'NemesIIS.Hunting.psm1') -Force
$script:passed = 0
function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw "FAIL: $Message" }
    $script:passed++
}
function Assert-Throws {
    param([scriptblock]$Action, [string]$Message)
    $threw = $false
    try { & $Action | Out-Null } catch { $threw = $true }
    Assert-True $threw $Message
}

$temporary = Join-Path ([System.IO.Path]::GetTempPath()) ('nemesiis-tests-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $temporary
try {
    foreach ($path in @('Invoke-NemesIISHunt.ps1', 'NemesIIS.Hunting.psm1', 'tests/Run-Tests.ps1')) {
        $tokens = $null; $errors = $null
        $null = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root $path), [ref]$tokens, [ref]$errors)
        Assert-True (@($errors).Count -eq 0) "PowerShell parsing: $path ($errors)"
    }
    $iocs = @(Import-NemesIndicators (Join-Path $root 'indicators/iocs.csv'))
    # Windows PowerShell 5.1 emits a JSON array as one pipeline object; ForEach-Object unrolls it on all versions.
    $sources = @(Get-Content -Raw (Join-Path $root 'indicators/sources.json') | ConvertFrom-Json | ForEach-Object { $_ })
    Assert-True ($sources.Count -gt 1 -and $null -ne $sources[0].PSObject.Properties['id']) 'Source register parsed as individual entries'
    $sourceIds = @($sources | ForEach-Object { $_.id })
    foreach ($ioc in $iocs) {
        Assert-True ($ioc.source_id -in $sourceIds) "Resolvable provenance for $($ioc.value)"
    }
    $invalid = Join-Path $temporary 'invalid.csv'
    @'
type,value,role,confidence,source_id,context
sha256,abc,payload,reported-malicious,test,Invalid length
'@ | Set-Content $invalid
    Assert-Throws { Import-NemesIndicators $invalid } 'Reject malformed hash rather than repairing it'
    @'
type,value,role,confidence,source_id,context
ipv4,999.1.2.3,c2,reported-malicious,test,Invalid address
'@ | Set-Content $invalid
    Assert-Throws { Import-NemesIndicators $invalid } 'Reject invalid IP address'
    Assert-True (@(Find-NemesTextIndicator 'x38.33.137.165 138.33.137.165 38.33.137.1650' $iocs).Count -eq 0) 'IP token boundaries'
    Assert-True (@(Find-NemesTextIndicator 'http://38.33.137.165:21053/' $iocs).value -contains '38.33.137.165') 'IP followed by port'
    Assert-True (@(Find-NemesTextIndicator 'not888317.xyz 888317.xyz.evil' $iocs).Count -eq 0) 'Domain token boundaries'
    Assert-True (@(Find-NemesTextIndicator 'https://888317.xyz/path' $iocs).value -contains '888317.xyz') 'Domain in URL'
    Assert-True (@(Find-NemesTextIndicator 'https://filebin.net/unrelated/test.ps1' $iocs).Count -eq 0) 'Do not flag shared hosting provider'
    Assert-True (@(Find-NemesTextIndicator 'http://38.33.137.165:30858/WmdrbOther' $iocs | Where-Object type -eq 'url').Count -eq 0) 'Full URL boundary prevents longer-path match'
    Assert-True (@(Find-NemesTextIndicator '"http://38.33.137.165:30858/Wmdrb"' $iocs | Where-Object type -eq 'url').Count -eq 1) 'Full URL inside quotes'
    Assert-True (@(Find-NemesTextIndicator 'https://filebin.net/nemesiis2026/test.ps1' $iocs | Where-Object type -eq 'url').Count -eq 1) 'Explicit staging prefix permits suffix'
    Assert-True (@(Find-NemesTextIndicator '"C:\ProgramData\winsvc.exe"' $iocs | Where-Object type -eq 'filepath').Count -eq 1) 'Reported path inside command quotes'
    Assert-True (@(Find-NemesTextIndicator 'C:\ProgramData\winsvc.exe.old' $iocs | Where-Object type -eq 'filepath').Count -eq 0) 'File path boundary'
    $encoded = '/%E2%80%9D,1)%E2%80%A8Shared%20Sub%20New/.../Windows/WinSxS/component/default.aspx'
    Assert-True (@(Test-NemesRequest $encoded) -contains 'IIS-REQUEST-INJECTION') 'Encoded request injection'
    Assert-True (@(Test-NemesRequest ($encoded -replace '%', '%25')) -contains 'IIS-REQUEST-INJECTION') 'Double-encoded request injection'
    Assert-True (@(Test-NemesRequest (ConvertFrom-NemesUrlEncoding $encoded)) -contains 'IIS-REQUEST-INJECTION') 'Decoded Unicode request injection'
    Assert-True (@(Test-NemesRequest '/Windows/WinSxS/component/default.aspx') -contains 'IIS-REQUEST-PIVOT') 'WinSxS target is only a pivot'
    Assert-True (@(Test-NemesRequest '/default.aspx?search=hello').Count -eq 0) 'Ordinary page is not suspicious'
    Assert-True (@(Test-NemesRequest '/images/.../test.png').Count -eq 0) 'Traversal alone is not enough'
    Assert-True (@(Test-NemesRequest '/(X(A))/a/..?q=1') -contains 'IIS-REQUEST-COOKIELESS') 'Cookieless token with stale-query shape'
    Assert-True (@(Test-NemesRequest '/(X(A))/x%E2%80%A8y') -contains 'IIS-REQUEST-COOKIELESS') 'Cookieless token with encoded line separator'
    Assert-True (@(Test-NemesRequest '/(S(abc))/default.aspx').Count -eq 0) 'Ordinary cookieless session URL is not suspicious'
    $fullChain = @(Test-NemesRequest '/(X(A))/:%E2%80%9D,1)%E2%80%A8Shared+Sub+New/.../Windows/WinSxS/c/default.aspx')
    Assert-True ($fullChain.Count -eq 1 -and $fullChain[0] -eq 'IIS-REQUEST-INJECTION') 'Full chain reports injection only, not cookieless duplicate'
    Assert-True (@(Find-NemesTextIndicator 'GET /x 200 nemesiis-cve-2026-142748-poc' $iocs | Where-Object type -eq 'user_agent').Count -eq 1) 'PoC User-Agent'
    Assert-True (@(Find-NemesTextIndicator 'Mozilla/5.0+(compatible;+NEMESIIS-AUDITOR/1.0)' $iocs | Where-Object type -eq 'user_agent').Count -eq 1) 'User-Agent substring, case-insensitive'
    Assert-True (@(Test-NemesProcess 'C:\Windows\System32\cmd.exe' 'C:\Windows\System32\inetsrv\W3WP.EXE' '') -contains 'IIS-SUSPICIOUS-CHILD') 'Case-insensitive parent relationship without command-line logging'
    Assert-True (@(Test-NemesProcess 'whoami.exe' 'w3wp.exe' 'whoami') -contains 'IIS-SUSPICIOUS-CHILD') 'Direct discovery child without cmd'
    Assert-True (@(Test-NemesProcess 'vbc.exe' 'w3wp.exe' '') -contains 'IIS-VB-COMPILER') 'VB compiler is a low-specificity lead'
    Assert-True (@(Test-NemesProcess 'cmd.exe' 'explorer.exe' 'cmd /c dir').Count -eq 0) 'Normal administrative cmd'
    Assert-True (@(Test-NemesProcess 'reg.exe' 'cmd.exe' 'reg query HKLM\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys /s') -contains 'PROCESS-KEY-DISCOVERY') 'Key-discovery command independent of direct parent'
    Assert-True (@(Test-NemesProcess 'C:\Windows\System32\svchost.exe' 'services.exe' 'svchost.exe --bypass').Count -eq 0) 'Do not treat legitimate svchost path as temp payload'
    $data = ConvertFrom-NemesEventXml '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><EventData><Data Name="NewProcessName">C:\Windows\cmd.exe</Data><Data Name="CommandLine">a&amp;b</Data><Data Name="ParentProcessName">w3wp.exe</Data></EventData></Event>'
    Assert-True ($data['CommandLine'] -eq 'a&b' -and $data['ParentProcessName'] -eq 'w3wp.exe') 'Event XML names and escaped command lines'
    $data = ConvertFrom-NemesEventXml '<Event><EventData><Data>3005</Data><Data>Cannot use a leading .. to exit above the top directory.</Data></EventData></Event>'
    Assert-True ($data['Data0'] -eq '3005' -and $data['Data1'] -like '*leading ..*') 'Unnamed positional event data is preserved'
    $log = Join-Path $temporary 'iis.log'
    @(
        '#Fields: time date sc-status cs-uri-stem c-ip cs-uri-query'
        "01:00:00 2026-12-09 500 $encoded 192.0.2.1 -"
        "01:00:00 2026-12-07 200 $encoded 192.0.2.1 -"
        '01:00:00 2026-12-09 200 /default.aspx 192.0.2.1 -'
        '#Fields: date time c-ip cs-uri-stem cs-uri-query sc-status'
        "2026-12-09 02:00:00 192.0.2.1 $encoded - 404"
    ) | Set-Content $log -Encoding UTF8
    $since = ([datetime]'2026-12-08T00:00:00Z').ToUniversalTime()
    $until = ([datetime]'2026-12-10T00:00:00Z').ToUniversalTime()
    $hits = @(Read-NemesW3CLog $log $since $until $iocs)
    Assert-True ($hits.Count -eq 2) 'W3C header changes and time window; include HTTP 500 and 404'
    Assert-True ($hits[0].Line -eq 2 -and $hits[1].Line -eq 6) 'Exact evidence line locations'
    Assert-True ($hits[0].TimeUtc.EndsWith('Z')) 'W3C event timestamps are UTC'
    $writer = [System.IO.File]::Open($log, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite,
        [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete)
    try {
        Assert-True (@(Read-NemesW3CLog $log $since $until $iocs).Count -eq 2) 'Read an active W3C file while a writer holds it open'
    }
    finally { $writer.Dispose() }
    "undated $encoded" | Set-Content $log -Encoding UTF8
    $hits = @(Read-NemesW3CLog $log $since $until $iocs)
    Assert-True (@($hits | Where-Object Kind -eq 'Finding').Count -eq 1) 'Keep undated evidence'
    Assert-True (@($hits | Where-Object Kind -eq 'Gap').Count -eq 1) 'Explicit gap for missing W3C header'
    @(
        '#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri sc-status s-siteid s-reason s-queuename'
        "2026-12-09 03:00:00 192.0.2.9 50000 192.0.2.1 443 HTTP/1.1 GET $encoded 400 - BadRequest -"
        '2026-12-09 03:00:01 192.0.2.9 50001 192.0.2.1 443 HTTP/1.1 GET /ok 400 - BadRequest -'
    ) | Set-Content $log -Encoding UTF8
    $hits = @(Read-NemesW3CLog $log $since $until $iocs)
    Assert-True ($hits.Count -eq 1 -and $hits[0].Rule -eq 'IIS-REQUEST-INJECTION' -and $hits[0].Line -eq 2) 'HTTPERR cs-uri field parsed'
    $aspTemp = Join-Path $temporary 'Temporary ASP.NET Files'
    $null = New-Item -ItemType Directory -Path $aspTemp
    $compiled = Join-Path $aspTemp 'App_Web_default.aspx.cdcab7d2.x1.dll'
    '' | Set-Content $compiled
    Assert-True (@(Get-NemesFileRule (Get-Item $compiled) $false $since $iocs).Rule -contains 'FILE-ASPNET-COMPILATION') 'Recent compilation artifact'
    $other = Join-Path $temporary 'App_Web_elsewhere.dll'
    '' | Set-Content $other
    Assert-True (@(Get-NemesFileRule (Get-Item $other) $false $since $iocs).Count -eq 0) 'Compilation rule limited to Temporary ASP.NET Files'
    $webFile = Join-Path $temporary 'w1234abcd.aspx'
    'Synthetic benign page' | Set-Content $webFile
    $file = Get-Item $webFile
    Assert-True (@(Get-NemesFileRule $file $true $since $iocs).Rule -contains 'FILE-RECENT-WEB') 'Recent web file'
    Assert-True (@(Get-NemesFileRule $file $false $since $iocs).Count -eq 0) 'Only web roots produce recent-web finding'
    $file.LastWriteTimeUtc = $since.AddDays(-2)
    $file.CreationTimeUtc = $since.AddDays(-2)
    $file.Refresh()
    Assert-True (@(Get-NemesFileRule $file $true ([datetime]::UtcNow.AddYears(1)) $iocs).Count -eq 0) 'Older web files do not match recent-web rule'
    $markerFile = Join-Path $temporary 'KB123456.tmp'
    '' | Set-Content $markerFile
    Assert-True (@(Get-NemesFileRule (Get-Item $markerFile) $false $since $iocs).Rule -contains 'FILE-OUTPUT-PIVOT') 'Reported temporary output filename'
    $shown = @()
    if (-not $onWindows) { $shown = @(& (Join-Path $root 'Invoke-NemesIISHunt.ps1') -ShowIndicators) }
    Assert-True ($onWindows -or $shown.Count -eq $iocs.Count) 'Indicator-only mode works without Windows or live checks'
    Assert-Throws { ConvertFrom-NemesEventXml '<!DOCTYPE e [<!ENTITY x "y">]><Event><EventData><Data Name="a">&x;</Data></EventData></Event>' } 'Reject DTDs in event XML'
    Assert-True ((ConvertTo-NemesCsvSafeValue '=HYPERLINK("http://example.invalid","x")') -eq '''=HYPERLINK("http://example.invalid","x")') 'Neutralise formula cell'
    foreach ($prefix in '+', '-', '@', "`t", "`r", [string][char]0xFF1D) {
        Assert-True ((ConvertTo-NemesCsvSafeValue ($prefix + 'x')).StartsWith("'")) "Neutralise CSV prefix code $([int][char]$prefix)"
    }
    Assert-True ((ConvertTo-NemesCsvSafeValue 'C:\inetpub\logs') -eq 'C:\inetpub\logs') 'Ordinary CSV value unchanged'
    Assert-True ((ConvertTo-NemesCsvSafeValue $null) -eq '') 'Null CSV value'
    $csvPath = Join-Path $temporary 'safe.csv'
    [pscustomobject]@{ Evidence = '=cmd|'' /c calc''!A1'; Count = 3 } | ConvertTo-NemesCsvSafeRecord |
        Export-Csv -LiteralPath $csvPath
    $csvRow = Import-Csv -LiteralPath $csvPath
    Assert-True ($csvRow.Evidence.StartsWith("'=") -and $csvRow.Count -eq '3') 'CSV record export is neutralised'

    # Exercise collector helpers without invoking any Windows live commands.
    $tokens = $null; $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile(
        (Join-Path $root 'Invoke-NemesIISHunt.ps1'), [ref]$tokens, [ref]$parseErrors)
    foreach ($definition in $ast.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -in @('Get-EvidenceFile', 'Read-LocalXml', 'Read-EventSource', 'Get-PathSyntaxProblem',
                'Get-PathChain', 'Get-UnsafeDirectoryReason', 'Format-Sid', 'Get-AclProblem')
    }, $false)) {
        . ([scriptblock]::Create($definition.Extent.Text))
    }
    foreach ($safePath in 'C:\inetpub\logs\LogFiles', 'D:\Sites\Portal\', 'C:\') {
        Assert-True ($null -eq (Get-PathSyntaxProblem $safePath)) "Accept local path $safePath"
    }
    foreach ($unsafePath in '\\attacker\share\logs', '\\?\C:\inetpub', '\\.\pipe\x', 'logs', 'C:\a\..\b',
        'C:\inetpub\%LOGROOT%', 'C:\file.txt:stream', 'C:/inetpub', '', 'C:\a\.\b') {
        Assert-True ($null -ne (Get-PathSyntaxProblem $unsafePath)) "Reject path '$unsafePath'"
    }
    Assert-True ((@(Get-PathChain 'C:\a\b') -join '|') -eq 'C:\|C:\a|C:\a\b') 'Path component chain'
    Assert-True ((@(Get-PathChain 'C:\') -join '|') -eq 'C:\') 'Drive root chain'

    $trusted = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-21-1-2-3-1001')
    function New-TestRule {
        param([string]$Sid, [long]$Rights, [string]$Type = 'Allow', [int]$Propagation = 0)
        [pscustomobject]@{ AccessControlType = $Type; PropagationFlags = $Propagation; FileSystemRights = $Rights
            IdentityReference = [pscustomobject]@{ Value = $Sid } }
    }
    function Get-Acl {
        param([string]$LiteralPath)
        $acl = [pscustomobject]@{ Owner = $script:testOwner; Rules = $script:testRules }
        $acl | Add-Member -MemberType ScriptMethod -Name GetOwner -Value { param($type) [pscustomobject]@{ Value = $this.Owner } }
        $acl | Add-Member -MemberType ScriptMethod -Name GetAccessRules -Value { param($a, $b, $type) $this.Rules }
        $acl
    }
    $objectMask = 0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
    $rootMask = 0x40 -bor 0x40000 -bor 0x80000 -bor 0x10000000
    $script:testOwner = 'S-1-5-32-544'
    $script:testRules = @((New-TestRule 'S-1-5-18' 0x1F01FF), (New-TestRule 'S-1-5-32-545' 0x1200A9))
    Assert-True (@(Get-AclProblem 'C:\tool' $objectMask $trusted).Count -eq 0) 'Admin-only ACL with read-only Users is trusted'
    $script:testRules = @(New-TestRule 'S-1-5-11' 0x1301BF)
    Assert-True (@(Get-AclProblem 'C:\tool' $objectMask $trusted).Count -eq 1) 'Authenticated Users Modify is rejected'
    $script:testRules = @(New-TestRule 'S-1-1-0' 0x40000000)
    Assert-True (@(Get-AclProblem 'C:\tool' $objectMask $trusted).Count -eq 1) 'Generic write is rejected'
    $script:testRules = @(New-TestRule 'S-1-5-11' 0x1301BF -Propagation 2)
    Assert-True (@(Get-AclProblem 'C:\tool' $objectMask $trusted).Count -eq 0) 'Inherit-only ACE does not apply to the object'
    $script:testRules = @(New-TestRule 'S-1-5-11' 0x1301BF -Type 'Deny')
    Assert-True (@(Get-AclProblem 'C:\tool' $objectMask $trusted).Count -eq 0) 'Deny ACE grants nothing'
    $script:testRules = @(New-TestRule 'S-1-5-11' 0x4)
    Assert-True (@(Get-AclProblem 'C:\' $rootMask $trusted).Count -eq 0) 'Create-folder right on drive root is tolerated'
    $script:testRules = @(New-TestRule 'S-1-5-11' 0x40)
    Assert-True (@(Get-AclProblem 'C:\' $rootMask $trusted).Count -eq 1) 'Delete-child right on an ancestor is rejected'
    $script:testOwner = 'S-1-5-20'; $script:testRules = @()
    Assert-True (@(Get-AclProblem 'C:\tool' $objectMask $trusted).Count -eq 1) 'Untrusted owner is rejected'
    $script:testOwner = 'S-1-5-21-1-2-3-1001'
    Assert-True (@(Get-AclProblem 'C:\tool' $objectMask $trusted).Count -eq 0) 'Current user owner is trusted'
    Remove-Item function:Get-Acl

    if ($onWindows) {
        $tool = Join-Path $temporary 'tool'
        $null = New-Item -ItemType Directory -Path $tool
        $lockedAcl = [System.Security.AccessControl.DirectorySecurity]::new()
        $lockedAcl.SetAccessRuleProtection($true, $false)
        foreach ($sid in @('S-1-5-18', 'S-1-5-32-544', [Security.Principal.WindowsIdentity]::GetCurrent().User.Value)) {
            $lockedAcl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
                [System.Security.Principal.SecurityIdentifier]::new($sid), 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
        }
        Set-Acl -LiteralPath $tool -AclObject $lockedAcl
        # Items created after locking inherit the administrator-only ACL.
        $null = New-Item -ItemType Directory -Path (Join-Path $tool 'indicators')
        Copy-Item (Join-Path $root 'Invoke-NemesIISHunt.ps1'), (Join-Path $root 'NemesIIS.Hunting.psm1') $tool
        Copy-Item (Join-Path $root 'indicators/iocs.csv') (Join-Path $tool 'indicators')
        Assert-True (@(& (Join-Path $tool 'Invoke-NemesIISHunt.ps1') -ShowIndicators).Count -eq $iocs.Count) 'Windows: administrator-only tool location is accepted'
        Assert-True ($null -eq (Get-UnsafeDirectoryReason $tool)) 'Windows: plain local directory accepted'
        $junction = Join-Path $temporary 'junction'
        $null = New-Item -ItemType Junction -Path $junction -Target $tool
        Assert-True ((Get-UnsafeDirectoryReason $junction) -like 'Reparse point*') 'Windows: junction rejected'
        Assert-True ((Get-UnsafeDirectoryReason (Join-Path $junction 'indicators')) -like 'Reparse point*') 'Windows: junction as intermediate component rejected'
        Assert-True ((Get-UnsafeDirectoryReason (Join-Path $tool 'missing')) -like 'Directory missing*') 'Windows: missing directory reported'
        $openAcl = Get-Acl -LiteralPath $tool
        $openAcl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
            [System.Security.Principal.SecurityIdentifier]::new('S-1-1-0'), 'Modify', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
        Set-Acl -LiteralPath $tool -AclObject $openAcl
        $refused = $false
        try { & (Join-Path $tool 'Invoke-NemesIISHunt.ps1') -ShowIndicators | Out-Null }
        catch { $refused = $_.Exception.Message -like 'Refusing to run*' }
        Assert-True $refused 'Windows: Everyone-writable tool location is refused before module import'
    }
    else {
        # Non-Windows paths are not drive paths; substitute only existence for the Windows-specific check.
        function Get-UnsafeDirectoryReason {
            param([string]$Path)
            if (Test-Path -LiteralPath $Path -PathType Container) { return $null }
            return 'Directory missing or inaccessible'
        }
    }
    $script:gaps = [System.Collections.Generic.List[object]]::new()
    $script:collectorFindings = [System.Collections.Generic.List[object]]::new()
    function Add-Gap {
        param([string]$Location, [string]$Message)
        $script:gaps.Add([pscustomobject]@{ Location = $Location; Message = $Message })
    }
    function Add-Finding {
        param([string]$Rule, [string]$Location, [string]$Evidence, [string]$Severity = 'Warning',
            [string]$TimeUtc = '', [string]$Indicator = '', [string]$SourceId = '')
        $script:collectorFindings.Add([pscustomobject]@{ Rule = $Rule; Location = $Location; Evidence = $Evidence; TimeUtc = $TimeUtc })
    }
    function Find-TextIoc {
        param([string]$Text, [string]$Location, [string]$TimeUtc = '')
        foreach ($ioc in @(Find-NemesTextIndicator $Text $iocs)) {
            Add-Finding 'REPORTED-INDICATOR' $Location $Text -Indicator $ioc.value -TimeUtc $TimeUtc
        }
    }
    $tree = Join-Path $temporary 'tree'
    $null = New-Item -ItemType Directory -Path $tree
    foreach ($name in 'a.txt', 'b.txt', 'c.txt') { 'benign' | Set-Content (Join-Path $tree $name) }
    $enumerated = @(Get-EvidenceFile $tree 2)
    Assert-True ($enumerated.Count -eq 2) 'Collector file enumeration respects exact cap'
    Assert-True ($script:gaps.Count -eq 1 -and $script:gaps[0].Message -like '*limit 2*') 'File cap explicitly reported'
    $script:gaps.Clear()
    Assert-True (@(Get-EvidenceFile $tree 3).Count -eq 3) 'Exactly at file cap is not truncated'
    Assert-True ($script:gaps.Count -eq 0) 'No false truncation at exact cap'
    $null = Get-EvidenceFile (Join-Path $tree 'missing') 3
    Assert-True ($script:gaps.Count -eq 1) 'Missing directory explicitly reported'
    $xmlPath = Join-Path $temporary 'config.xml'
    '<configuration><site name="Synthetic" /></configuration>' | Set-Content $xmlPath
    Assert-True ((Read-LocalXml $xmlPath).configuration.site.name -eq 'Synthetic') 'Local XML configuration reading'
    '<!DOCTYPE test [<!ENTITY x "test">]><test>&x;</test>' | Set-Content $xmlPath
    Assert-Throws { Read-LocalXml $xmlPath } 'Reject DTDs in local configuration'
    $script:eventFixtures = @(
        [pscustomobject]@{
            Id = 4688; RecordId = 12; TimeCreated = $since.AddHours(2)
            RawXml = '<Event><EventData><Data Name="NewProcessName">C:\Windows\cmd.exe</Data><Data Name="ParentProcessName">C:\Windows\inetsrv\w3wp.exe</Data><Data Name="CommandLine">cmd /c echo NEMESIIS-RCE:test</Data></EventData></Event>'
        }
        [pscustomobject]@{
            Id = 4663; RecordId = 11; TimeCreated = $since.AddHours(1)
            RawXml = '<Event><EventData><Data Name="ProcessName">C:\Windows\inetsrv\w3wp.exe</Data><Data Name="ObjectName">C:\Windows\WinSxS\component\default.aspx</Data><Data Name="AccessMask">0x1</Data></EventData></Event>'
        }
    )
    foreach ($event in $script:eventFixtures) { $event | Add-Member -MemberType ScriptMethod -Name ToXml -Value { $this.RawXml } }
    function Get-WinEvent {
        [CmdletBinding()]
        param([string]$ListLog, [string]$LogName, [switch]$Oldest, [int]$MaxEvents, [hashtable]$FilterHashtable)
        if ($ListLog) { return [pscustomobject]@{ IsEnabled = $true } }
        if ($Oldest) { return [pscustomobject]@{ TimeCreated = $since.AddDays(-1) } }
        $script:eventFixtures | Where-Object { $_.Id -in $FilterHashtable.Id } | Select-Object -First $MaxEvents
    }
    $Since = $since; $Until = $until; $MaxEventsPerLog = 10
    $script:sectionCount = 0; $script:gaps.Clear()
    Read-EventSource 'Synthetic-Security' @(4688, 4663)
    Assert-True ($script:collectorFindings.Rule -contains 'IIS-SUSPICIOUS-CHILD') 'Collector maps Security 4688 parent fields'
    Assert-True ($script:collectorFindings.Rule -contains 'IIS-WINSXS-ACCESS') 'Collector maps Security 4663 access fields'
    Assert-True ($script:collectorFindings.Location -contains 'Synthetic-Security/12') 'Collector preserves event record ID'
    Assert-True ($script:sectionCount -eq 2) 'Collector counts matching events'
    Assert-True ($script:gaps.Count -eq 1) 'Readable channel still discloses audit-configuration uncertainty'
    $MaxEventsPerLog = 1; $script:sectionCount = 0; $script:gaps.Clear(); $script:collectorFindings.Clear()
    Read-EventSource 'Synthetic-Security' @(4688, 4663)
    Assert-True ($script:collectorFindings.Rule -notcontains 'IIS-WINSXS-ACCESS') 'Event cap omits older matching event'
    Assert-True (@($script:gaps | Where-Object Message -like '*older matching events omitted*').Count -eq 1) 'Event cap explicitly reported'
    $aspnetEvent = [pscustomobject]@{
        Id = 1309; RecordId = 77; TimeCreated = $since.AddHours(3)
        RawXml = '<Event><EventData><Data>3005</Data><Data>An unhandled exception has occurred.</Data><Data>/(X(A))/:%E2%80%9D,1)%E2%80%A8Shared%20Sub%20New/.../Windows/WinSxS/c/default.aspx</Data><Data>Cannot use a leading .. to exit above the top directory.</Data></EventData></Event>'
    }
    $aspnetEvent | Add-Member -MemberType ScriptMethod -Name ToXml -Value { $this.RawXml }
    $script:eventFixtures = @($aspnetEvent)
    $MaxEventsPerLog = 10; $script:sectionCount = 0; $script:gaps.Clear(); $script:collectorFindings.Clear()
    Read-EventSource 'Synthetic-Application' @(1309)
    Assert-True ($script:collectorFindings.Rule -contains 'ASPNET-1309-TRAVERSAL') 'Collector flags ASP.NET 1309 traversal error'
    Assert-True ($script:collectorFindings.Rule -contains 'IIS-REQUEST-INJECTION') 'Collector applies request predicate to 1309 URL data'
    Assert-True (@($script:gaps).Count -eq 1) 'Successful read with no error records adds only the audit-coverage gap'
    function Get-WinEvent {
        [CmdletBinding()]
        param([string]$ListLog, [string]$LogName, [switch]$Oldest, [int]$MaxEvents, [hashtable]$FilterHashtable)
        if ($ListLog) { return [pscustomobject]@{ IsEnabled = $true } }
        if ($Oldest) { return [pscustomobject]@{ TimeCreated = $since.AddDays(-1) } }
        Write-Error -Message 'No events were found that match the specified selection criteria.' -ErrorId 'NoMatchingEventsFound'
        Write-Error -Message 'Synthetic channel read failure' -ErrorId 'SyntheticReadFailure'
    }
    $script:sectionCount = 0; $script:gaps.Clear(); $script:collectorFindings.Clear()
    Read-EventSource 'Synthetic-Errors' @(1)
    Assert-True (@($script:gaps | Where-Object Message -eq 'Synthetic channel read failure').Count -eq 1) 'Read error becomes a coverage gap'
    Assert-True (@($script:gaps | Where-Object Message -like 'No events were found*').Count -eq 0) 'No-matching-events is not a coverage gap'
    Write-Host "PASS: $script:passed assertions. Synthetic tests only; Windows live collection requires separate validation."
}
finally {
    # Remove the junction itself first so recursive deletion never traverses it.
    $junctionPath = Join-Path $temporary 'junction'
    if (Test-Path -LiteralPath $junctionPath) { [System.IO.Directory]::Delete($junctionPath) }
    Remove-Item -LiteralPath $temporary -Recurse -Force
}
