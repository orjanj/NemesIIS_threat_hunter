# NemesIIS Threat Hunt Helper

> [!WARNING]
> This script is provided for defensive security operations and incident response. Test it in your environment before relying on it operationally.

Local, non-remediating **PowerShell** hunting for **CVE-2026-142748 (NemesIIS)** on Windows servers running classic ASP.NET on .NET Framework under IIS, plus source-attributed indicators and SIEM searches.

Selected public reporting reviewed: **25 December 2026**; all registered source URLs were checked for reachability, not all re-read in full. This is a point-in-time defensive tool, not a vulnerability scanner or a compromise verdict.

## Versioning

Releases use `x.y.z` semantics:

- `x` is reserved for major changes to the project's scope or compatibility.
- `y` increments when the release adds new indicators, including network, file, task, header, malware-name or correlation values.
- `z` increments for releases without new indicators, such as documentation, detection-logic, compatibility or maintenance changes.

When `z` is zero, the project may display the version without the trailing zero, for example `1.12` rather than `1.12.0`.

## Quick start

Copy this repository's script, module and `indicators` directory to an administrator-only directory on the server (see [Secure placement](#secure-placement)). Open **64-bit Windows PowerShell 5.1 or PowerShell 7** as administrator, following your organization's script-signing/execution policy.

Lock down the tool directory **before** the first run, otherwise the script refuses to start:

```powershell
icacls C:\NemesIIS /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F'
```

```powershell
# Local live hunt. Creates a new report directory; makes no remediation changes.
.\Invoke-NemesIISHunt.ps1

# Add hashes of all files enumerated in the selected roots, irrespective of age.
# This increases disk I/O and may trigger on-access antivirus scanning.
.\Invoke-NemesIISHunt.ps1 -HashFiles -OutputDirectory 'D:\IR\NemesIIS-001'

# Include non-default logs, application/virtual-directory roots and app-pool temp.
.\Invoke-NemesIISHunt.ps1 `
    -Since '2026-12-08T00:00:00Z' `
    -IisLogPath 'D:\IISLogs' `
    -WebRoot 'D:\Sites\CustomerPortal' `
    -ArtifactPath 'C:\Users\PoolAccount\AppData\Local\Temp','D:\CollectedArtifacts' `
    -HashFiles -OutputDirectory 'D:\IR\NemesIIS-002'

# List indicators without running live checks or creating reports.
.\Invoke-NemesIISHunt.ps1 -ShowIndicators
```

Only run on systems you are authorized to investigate. Prefer forensic acquisition and offline analysis when preservation takes priority over live triage. The live script is **not an offline forensic-image analyzer**.

### Secure placement

The server may already be compromised, and the script runs elevated. Before importing its module, the script refuses to run if any principal other than Administrators, SYSTEM, TrustedInstaller or the current user can modify the tool files or directories, or can rename or replace any parent directory. The same check covers the report parent directory. Running from UNC shares, mapped network drives, removable drives or paths containing links/junctions is refused.

Prepare a local administrator-only directory, then copy the tool into it:

```powershell
$tool = 'C:\NemesIIS'
New-Item -ItemType Directory -Path $tool | Out-Null
icacls $tool /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F'
# Copy Invoke-NemesIISHunt.ps1, NemesIIS.Hunting.psm1 and indicators\iocs.csv into $tool.
```

Parent directories matter too. A directory created directly under `C:\` inherits *Authenticated Users: Modify*, so a deeper path such as `C:\IR\NemesIIS` is refused unless `C:\IR` is locked down as well. The same applies to a custom `-OutputDirectory` parent such as `D:\IR`. The current user is trusted, so the script also refuses to run when the tool directory is owned by a different administrator account. In that case, have the owning account run it or reassign ownership to Administrators.

Avoid `C:\Windows\Temp`, `C:\ProgramData`, `C:\Users\Public`, web roots and shared folders. A refusal message lists each offending owner or access rule. Correct the permissions rather than weakening the check; there is deliberately no bypass switch.

#### "Refusing to run: principals other than Administrators ..."

The tool directory still inherits permissions from its parent. On a directory created directly under `C:\`, the typical message is:

```text
C:\NemesIIS grants write, delete or permission rights to BUILTIN\Users (S-1-5-32-545).
```

It can appear twice, because `BUILTIN\Users` inherits two separate rules: one to create files and one to create subdirectories. Fix it in an elevated PowerShell session; files already copied into the directory inherit the new permissions:

```powershell
icacls C:\NemesIIS /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F'
```

`/inheritance:r` removes inherited permissions, and `/grant:r` gives full control only to Administrators (`S-1-5-32-544`) and SYSTEM (`S-1-5-18`). The SIDs are used instead of names so the command also works on non-English Windows. If the message names a **parent** directory, apply the same command to that directory or move the tool directly under the drive root.

## Repository contents

| File | Purpose |
| --- | --- |
| [Invoke-NemesIISHunt.ps1](./Invoke-NemesIISHunt.ps1) | Local Windows live collector, findings and coverage reports |
| [NemesIIS.Hunting.psm1](./NemesIIS.Hunting.psm1) | Indicator validation, log parsing and hunting predicates |
| [indicators/iocs.csv](./indicators/iocs.csv) | Refanged, typed indicators for tool and SIEM use |
| [indicators/sources.json](./indicators/sources.json) | Source URLs, review date and retrieval limitations |
| [IOCS.md](./IOCS.md) | Indicator interpretation, behavioral pivots and exclusions |
| [siem/](./siem/README.md) | Defender XDR, Sentinel, Splunk and Elastic queries |
| [tests/Run-Tests.ps1](./tests/Run-Tests.ps1) | Dependency-free synthetic regression tests |
| [CHANGELOG.md](./CHANGELOG.md) | Version history |

The supplied example directory is an untouched, ignored reference template. It is not part of this tool's indicator set, imports or runtime dependencies.

## Scope and safety

- **A finding is an investigation lead**, not proof of exploitation or malicious intent.
- **No findings do not establish that a server is clean.** In-process payloads, stolen keys, deleted artifacts, missing logs and rotated infrastructure can evade these checks.
- The tool never sends exploit/test HTTP requests, resolves indicator domains, downloads payloads, patches, rotates keys, changes auditing, adds exclusions, mounts registry hives, kills processes, or restarts services.
- It reads local state and writes only its new report directory, which it restricts to Administrators, SYSTEM and the current user. Live execution still changes volatile state and can affect filesystem access metadata, PowerShell logs and antivirus telemetry.
- Every directory is validated before it is opened. UNC, device, relative and unexpanded paths, non-fixed drives and any path component that is a link, junction or mount point are reported as coverage gaps and never accessed. This prevents planted IIS configuration from steering the elevated session to an attacker-controlled SMB share and leaking its credentials.
- It does not declare patch compliance. Installed .NET versions, `Get-HotFix` output, HTTP errors or newer application targets are not proof that the applicable fix is effective.
- It does not inspect memory, decrypt traffic, enumerate every persistence technique, extract machine keys, read credential values from application configuration, or recover deleted evidence.
- It is scoped to NemesIIS, with a small set of clearly labelled `IIS2BLEED-*` checks for the separate HTTP.sys vulnerability CVE-2026-145705 (see below). It also has clearly labelled `CVE105519-*` checks for the out-of-band IIS path-equivalence bug CVE-2026-105519. The vulnerabilities are not treated as equivalent, and no IIS2Bleed or CVE-2026-105519 indicators are mixed into the NemesIIS register.
- Code and documentation are English. No external PowerShell modules are required.

## What it checks

| Section | Checks and caveats |
| --- | --- |
| Host/IIS inventory | OS, boot time, installed hotfixes, application pools and global module names/paths. Discovers local application and virtual-directory physical paths and configured W3C log directories from local `applicationHost.config`. Does not evaluate effective inherited site configuration, shared IIS configuration or module legitimacy. |
| Current processes | Suspicious **direct** children of `w3wp.exe`, completion markers `NEMESIIS-END`, `NemesIISEND-`, `NEMESIIS-EOF-`, `ENDNMSS` and `__EXIT__`, VB/C# compilers, `MSBuild.exe`, argument-less `notepad.exe`, PowerShell/PowerShell 7 `.txt` downloads from `*.trycloudflare.com`, the reported `160.119.71.127/bins/win.exe` second-stage attempt, temp-path TDGate pivots, and cloud-credential/secret-search pivots. Completion markers are only elevated to this contextual finding under a direct IIS worker parent; `__EXIT__` is generic and is not a standalone compromise indicator. A compiler followed by a shell process from the same IIS worker within one second is represented in Defender XDR hunting. Secret-search and process matches can be authorized activity. IIS-to-MSBuild, the Cloudflare-tunnel download correlation and the reported IIS PowerShell second-stage URL are high-value investigation leads; honeypot telemetry does not establish successful download or execution. Argument-less Notepad is a process-only lead until correlated with the reported network address. Parent creation time guards against obvious PID reuse. This is not a historical descendant graph. |
| Current TCP connections | Exact remote-IP and correlation-CIDR matches, including owner PID and remote port. `143.244.55.0/24` is range-correlation only, not a blocking recommendation. No historical network/UDP inspection or DNS lookup. |
| Security log | 4688 process creation; 4663 access to WinSxS `default.aspx` by `w3wp.exe`, with a higher-priority `aspnet_webadmin` ReadData lead requiring `AccessList` `%%4416`; 4698/4699 task creation/deletion, including DeviceHealth tasks that combine the reported `\Microsoft\Windows\DeviceHealth\` path, `RegistrationTrigger` and `MSBuild.exe`; 4698/4702 `UpdateIntegrity` tasks referencing `datacheck.js`, `WinDefUpd`/`WinDefUpdBoot`, reported ARTEX names `WinComponent`/`WinUpdate`/`WinWatchdog`, and `MicrosoftEdgeUpdateTask<4hex>` with `run.cmd`; and 4720/4732 events naming `nmsadm`. Event 4732 may contain a SID or unresolved member name rather than the account name; correlate the SID with 4720. Task names are correlation leads and can be legitimate; possible Pikabot attribution is unconfirmed. The 4663 lead requires success Audit File System and a ReadData success SACL on the carrier files; legitimate administration can match. Access is not proof of execution. |
| Sysmon | Event 1 processes; indicator matches in events 3, 11 and 22 for network, file and DNS telemetry. Adds PHOENIX worker-network pivots on ports 80/443/3000, IIS-created `nms`/`nn.txt`/`o`/`e` TEMP artifacts including `o_<6 characters>.txt`, numeric `nemesis_part_<NN>.txt` temporary staging, the five completion markers in direct IIS-worker child command lines, IIS worker writes of `zz_probe.txt`/`win_upd.aspx` below `C:\inetpub\wwwroot`, and named `_vti_<6hex>.aspx`, `fm_<hex>.aspx` and `Core_v<digits>.aspx` creations by `w3wp.exe` under the default web root. Also checks `C:\Windows\Temp\svchost.exe` and ASP.NET startup-registration changes. Correlate file creation with deployment records, requests and process ancestry; names alone are not proof of compromise. The `win.exe` creation and PowerShell process rules are separate correlations; join by process ancestry and time. Requires appropriate pre-existing Sysmon rules. |
| Sysmon image loads | Event 7 for `w3wp.exe` plus the reported `mcbuilder.exe`/`mrmcoreR.dll` pair. Modules loaded from `C:\Users\Public`, `C:\Windows\Temp`, `C:\ProgramData` (outside `Microsoft`) or a user `Temp` directory are reported. Non-`App_Web` DLL loads from `Temporary ASP.NET Files` or `ASPNET_Cache` are reported for PHOENIX correlation with `preStartInitList.web` and worker startup. Ordinary `App_Web_*` loads are not reported on their own, but are used to confirm whether a suspicious `.compiled` record's assembly was actually loaded. Many Sysmon configurations do not log event 7 for all processes; check your configuration. |
| PowerShell | Indicator matches and selected key-discovery pivots in 4104 script blocks, in Windows PowerShell and PowerShell Core channels. Fragmented script blocks are not reassembled; encoded commands are not executed or decoded. |
| Microsoft Defender | Microsoft-Windows-Windows Defender/Operational events 1116/1117/5007. Exact CVE-2026-142748 signatures, including the six `Exploit:Script/IISNemes.*` variants and campaign loader/worm names `Trojan:Win64/Convagent.DA!MTB`, `Trojan:Win64/Convagent.DB!MTB` and `Worm:Win32/IISNemes.A`, are classified as NemesIIS; the two SharePoint/IIS behavior names are kept as non-CVE-specific leads; `Exploit:Python/CVE-2026-145705.FA!MTB` / ThreatID `2147984083` is classified separately as IIS2Bleed; `Exploit:Win32/IISMemLeak.BT` and `Exploit:Script/IISLeak.A` are classified separately as CVE-2026-105519. Event 5007 is reported when `New Value` records `Exclusions\Paths` and the exact `C:\ProgramData\netsvc` directory; authorized Defender policy can produce the same event. |
| ASP.NET errors | Application event 1309 containing *Cannot use a leading .. to exit above the top directory*, plus the request predicate applied to the logged URL. Injected code runs **before** this error, so it does not mean the attempt failed. |
| IIS W3C and HTTPERR logs | Configured W3C directories and `%windir%\System32\LogFiles\HTTPERR`, where many rejected attempts only appear. Field-header-aware streaming, UTC event filtering, up to two URL-decoding passes, combined Unicode/VB/traversal patterns, cookieless-session rewrite shapes, generic `cve[-_]?2026[-_]?142748` User-Agent variants, and reported indicators including `nemesiis/2.0` and `NemesIIS-Audit/1.0`. Adds the combined WinSxS/`aspnet_webadmin`/U+201C/U+201D/U+2028 request lead. The `Mozilla/5.0` plus decoded Unicode URI correlation is a PoC-verified lead rather than confirmed attack-only telemetry. Adds `/ClientWebServic/`, `.aspz`, `autohunt/1.0` with `/iispost.php`, Field Effect hexadecimal `X-NemesIIS`, `X-Marker: PWNED-...` response, `143.244.55.0/24` `/owa/` scanning and multipart `Range` request pivots. Custom W3C/proxy fields retaining reported `X-C`, `X-NT`, `X-BEEWOS`, `X-XPRKPD`, `X-JBWHIR`, `Range`, SANS ISC's `X-Cmd` or the reported `X-Trace-Id` value are searched as correlations; standard IIS W3C logging does not retain arbitrary headers. POST with `X-Nemesis-Token` is reported only when a custom field retains the header; outbound proxy telemetry is needed to investigate the reported exfiltration, and raw evidence can contain sensitive values. JA4 fingerprints require separate TLS telemetry with an exact JA4 field. HTTP 200 is **not** required. Undated matching rows are retained and explicitly marked as a coverage gap. |
| Files | Reported names, paths, extensions and narrow patterns, including `o_<6 characters>.txt` under Windows Temp and `_vti_<6hex>.aspx`, `fm_<hex>.aspx` and `Core_v<digits>.aspx` under selected web roots; output-file pivots, recently created/modified `.aspx`, `.ashx`, `.asmx`, `.config` under selected web roots, and recent `App_Web_*.dll`/`.vb` compilation artifacts in Temporary ASP.NET Files. The local scan establishes only filename/path; correlate Sysmon/EDR creator telemetry with `w3wp.exe` and deployment records. Huntress ransomware additions include `DeviceHealth_*` staging directories, marker files and `.sorry`/`.tmpab`/`.tmpac`. PHOENIX pivots cover `preStartInitList.web`, `ASPNET_Cache\iisexpress_worker.exe` and the `mcbuilder.exe`/`mrmcoreR.dll` pair. `kh_of*`/`kh_ef*` names are limited to TEMP; `KH-END` is inspected only in matching files up to 1 MiB, with larger files reported as coverage gaps. Normal compilation and generic filenames can be false positives; correlate with requests and process ancestry. **`.compiled` records** in Temporary ASP.NET Files are read as text (up to 1 MiB) and matched against Elastic's VB directive-breakout logic in `virtualPath`; a hit is reported as `High` with the linked `App_Web_*` assembly, and states whether Sysmon 7 shows `w3wp.exe` loading that assembly. This works without IIS logs, as long as the compilation cache has not been cleared. Optional SHA-256 and SHA-1 (only computed when the register contains SHA-1 values) across **all** enumerated files below size limits, not just recent files. |
| Huntress `_vti` webshell pattern | `_vti_<6hex>.aspx` under `aspnet_client`, `system_web`, `Config` or `App_Start`. Files and IIS request paths are reported as leads; similarly named legitimate files are possible. |
| Webshell artifacts | In web roots: `.q7x` pages, hidden `.aspx`/`.ashx`/`.asmx`/`.q7x` files, and `web.config` files that register a non-standard extension with `PageBuildProvider` or `PageHandlerFactory` (reported by SOCRadar; a `.q7x` registration is `High`). In IIS logs: requests with a password parameter `p=` plus `c=whoami`, `c=host` or `c=mk`, and requests for `.q7x` pages. |
| IIS2Bleed (CVE-2026-145705) | Separate HTTP.sys vulnerability that can leak `web.config` and its machineKey. **Logs:** a 404 on an 8.3 short name such as `WEB~1.CON` (Win32 status 0) followed within 30 seconds by a 206 from the same client and server: `IIS2BLEED-OVERREAD` (`High`) when the 206 has Win32 status 998, otherwise `IIS2BLEED-PIVOT`. Correlation is per log file, so a pair split across a log rollover is missed. **System log:** event 1001 bugcheck 0x3B or 0x12E (`IIS2BLEED-BUGCHECK`; many other causes). **Inventory:** HTTP.sys `EnableHttp2Tls`, `EnableHttp2Cleartext` and `EnableHttp3` values, and which web roots' `web.config` files set an explicit machineKey (values are never read into the report). The fix is the December 2026 **Windows** update, separate from the .NET update for NemesIIS; patch status is not assessed. |
| CVE-2026-105519 | Separate IIS path-equivalence bug that bypasses ASP.NET Forms authentication rules; fixed by the out-of-band Windows update of 10 December 2026. MSRC lists KB5143580 (Server 2025), KB5143584 (Server 2022 including Hotpatch) and KB5143588 (Server 2025 Hotpatch), with package-specific Hotpatch instructions. The Windows update does not include the separate December 8 .NET update for CVE-2026-142748; install both where applicable and complete a full server restart. Patterns from Equixly's patch-diff analysis (no published request, IPs or hashes exist). **Logs:** a client refused with 302, 401 or 403 on a path and then given 200 without `cs-username` on a variant of the same path within 15 minutes (`CVE105519-AUTHZ-BYPASS`, `High`); cookieless session tokens `(S(`, `(X(`, `(A(`, `(F(` in request paths (`CVE105519-COOKIELESS-TOKEN`, `High` on `.ashx`, otherwise `Warning`; expected on sites that really use cookieless sessions). Variants are compared after decoding, removing cookieless tokens, collapsing `.` segments and slashes, trimming trailing dots and spaces, and ignoring case. Enable `cs-username` in IIS logging; IIS may log the normalized path, so also check proxy or WAF logs. **Inventory:** web.config files under web roots that enable Forms authentication or deny anonymous users (`deny users="?"`). Patch status is not assessed. |
| Local accounts | Local users named `svc32` or `svc_iis` followed by six hex characters, reported by Acronis, or `nmsadm`, reported by Unit 42. A name match alone is not proof; group membership and domain accounts are not reviewed. |
| Persistence | Reported task names and indicators in task actions; historical 4698/4702 detection covers `UpdateIntegrity` + `datacheck.js`, Autohunt `WinDefUpd`/`WinDefUpdBoot`, and ARTEX `WinComponent`/`WinUpdate`/`WinWatchdog`, while the current-task name alone is a lower-confidence lead. Also checks the reported DeviceHealth task path; PHOENIX's `preStartInitList.web` startup-registration file; service paths; the active `Global\WinSingle` mutex; `WinComponent` Run values and indicators in HKLM and loaded user hives; all-users Startup directory; the active reported Defender exclusion and Defender Operational 5007 changes to it. Task, registry, mutex, service and configuration matches alone require policy, process, timeline and host correlation. |

Default recursive file roots are discovered/supplied web roots, Windows Temp, the reported ProgramData miner directory, Public profile, all-users Startup and both 32- and 64-bit .NET 4 Temporary ASP.NET Files directories. Exact source-reported file paths are checked separately even outside those roots. Missing paths are reported rather than silently treated as inspected. Large Temporary ASP.NET Files trees can reach `-MaxFilesPerRoot`; truncation is reported as a coverage gap.

**Supply additional locations explicitly:** custom app-pool profile temp directories, other volumes and additional startup paths, for example:

```powershell
.\Invoke-NemesIISHunt.ps1 -HashFiles -ArtifactPath 'C:\Users\PoolAccount\AppData\Local\Temp'
```

Reported paths in the CSV retain the publishers' `C:` locations; they are not silently rewritten to the host's system drive. Use explicit roots on other drive layouts.

## Parameters and resource limits

| Parameter | Default / behavior |
| --- | --- |
| `-Since` | `2026-12-08T00:00:00Z`; use `Z` or an explicit timezone offset for reproducibility |
| `-Until` | Invocation time; must follow Since |
| `-IisLogPath` | Additional W3C **directories**, recursively searched for `.log`; not individual files |
| `-WebRoot` | Additional local web-root directories; all discovered local virtual directories are included |
| `-ArtifactPath` | Additional directories to enumerate and optionally hash |
| `-HashFiles` | Opt-in SHA-256 and SHA-1 file hashing; can be expensive on production servers |
| `-MaxEventsPerLog` | 100,000 matching events per channel; newest first; truncation reported |
| `-MaxFilesPerRoot` | 100,000 files per root; overlap can produce repeated findings |
| `-MaxHashMB` | 100 MiB per file; oversized files produce coverage gaps when hashing |
| `-MaxLogMB` | 1,024 MiB per log; oversized logs are skipped with a coverage gap |
| `-OutputDirectory` | Default: new unique subdirectory below the tool's `reports` directory. A custom path must be new, and its parent must already exist and pass the secure-placement check |
| `-ShowIndicators` | List the validated register only; also works in PowerShell on Linux |

Since/Until apply to **event and IIS log timestamps**. Process, network, registry, service, task and exclusion checks are current snapshots, even if a historical Until is supplied. Recent-web checks compare creation/modification timestamps with Since, with no historical snapshot implied. File timestamps can be forged; known-name/path checks and optional hashes do not depend on age.

Enumeration excludes reparse points, does not unpack archives and does not search arbitrary file content. Only W3C-format `.log` files (IIS and HTTPERR) are parsed; WAF, proxy logs, EVTX exports, gzip and ZIP require separate tooling or SIEM searches. Non-local, unresolved or linked web roots and log directories, including any supplied as parameters, are not traversed. Collect evidence on network shares separately with appropriate credentials. Finding evidence is capped at 8,192 characters per finding; longer values are marked as truncated.

Active W3C logs are opened with read/write/delete sharing so collection does not require stopping IIS. Files and telemetry can change during collection; the report is not an atomic forensic snapshot.

## Reports and exit codes

The console shows findings and a final count of leads, gaps and errors. The report directory contains:

- `report.json`: version, host, UTC window, indicator-register hash, inventory, full findings and section coverage.
- `coverage.csv`: each section's `Complete` or `Partial` status and examined count.
- `findings.csv`: full findings when there are leads, gaps or errors; omitted when there are none.

Each finding has `Severity`, `Rule`, `Section`, `TimeUtc` (when available), `Location`, `Indicator`, `SourceId`, and `Evidence`. Resolve semicolon-separated source IDs against [sources.json](./indicators/sources.json). `High` is used for reported-malicious file-hash matches; generic behavior, scanners, legitimate signed binaries and other correlations remain warnings.

| Exit | Meaning |
| --- | --- |
| `0` | No recorded coverage gaps/errors; **not** a clean-host verdict and not dependent on finding count |
| `1` | Partial coverage or fatal preflight/runtime failure reported by PowerShell |
| `2` | One or more collected section errors; report still written if possible |

Missing channels, unreadable directories, file limits and unrequested hashes appear as coverage gaps. Event channels are marked partial even when readable because the script cannot retrospectively establish that all required auditing and filtering existed. **Exit 1 is therefore expected on normal live runs.** Read the reports rather than treating nonzero as an infection verdict.

Inventory failures are isolated at section boundaries. A failure in a section can prevent the remaining checks **within that section** from running; it does not prevent later sections. Fatal startup or report-write failures are explicit PowerShell errors and may leave no final report.

### Sensitive evidence

Reports can contain URLs, usernames, command lines, script blocks and accidentally logged secrets. By default they stay inside the administrator-only tool directory; move them only to an access-controlled incident location, never to a shared web root or public repository. The tool does not redact command-line evidence. Treat CSV/JSON contents as untrusted data and do not execute captured commands. In the CSV files, any value beginning with `=`, `+`, `-`, `@`, a tab, a line break or their fullwidth forms is prefixed with `'` to prevent spreadsheet formula evaluation. `report.json` keeps the original values. Reports are ignored by Git only at the default location.

## Investigation workflow

1. Establish authorization, preserve relevant evidence, and record system time and log retention.
2. Run the lightweight hunt first; review coverage gaps. Add custom roots and bounded hashes as operationally appropriate.
3. Pivot from suspicious IIS requests to the same worker's endpoint events. Normal ASP.NET compilation can launch `vbc.exe`; compiler invocation alone is not proof. Reported paired compiler executions are useful correlation, but this tool does not count temporal pairs.
4. Hunt for direct children **and descendants** in EDR, key discovery, unexpected network activity, altered application files and persistence. In-process execution can produce no child process.
5. Apply the applicable **.NET Framework security update** and restart as Microsoft directs. Use the actual Windows/.NET combination and current supersedence information, not a universal KB or version threshold.
6. Where the application and deployment model permit, remove application-pool write access to web roots and use a separate controlled deployment identity. Validate application behavior before changing ACLs; some applications legitimately write content and need a different design. This reduces webshell persistence risk but does not patch the vulnerability or remove an existing compromise.
7. Where exploitation is suspected or confirmed, contain and investigate. After containment and patching, coordinate rotation of explicit and auto-generated ASP.NET machine keys, exposed credentials and application secrets; invalidate sessions and update web-farm members consistently. Patching alone does not revoke stolen keys.
8. Escalate confirmed unauthorized execution/persistence to incident response and recover/rebuild from a known-good state as appropriate.

Previdian's distinct mining-worm report identifies `WinDefendUpdate` with a `C:\Windows\Temp\heal.bat` action and a 12-minute schedule. Check historical Security 4698/4702 and current task actions alongside other indicators; the same worm was attempted through PHP vulnerabilities, so the task does not identify the initial vector. WithSecure reports a separate `MyTaska`/`C:\Windows\Temp\conhoz.exe` pair. Local unqualified mutex checks are limited to the collector session and do not establish which process owns a match.

Process-only hunting cannot detect every confirmed consequence: machine-key theft can occur through a short HTTP-only sequence without a command shell. Correlate HTTP/WAF telemetry, application access and cloud identities, including unusual Cloudflare Workers-delivered PowerShell behavior. EtherHiding may resolve C2 dynamically through Polygon, so static domain lists alone are incomplete. Treat reports that Server 2012/2012 R2 have no available update as unverified pending MSRC confirmation; prioritize isolation or migration when no supported remediation path is available.

Microsoft's [December .NET update matrix](https://learn.microsoft.com/en-us/dotnet/framework/release-notes/2026/12-08-december-cumulative-update) was readable during this review. The [MSRC advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748) returned a JavaScript shell to automated retrieval; consult it interactively for current authoritative applicability.

For the separate CVE-2026-105519, the Canadian Centre for Cyber Security lists corrected minimum builds: Server 2016 `14393.9784`, Server 2019 `17763.9625`, Server 2022 `20348.6019` and Server 2025 `26100.34034`. Azure App Service for Windows was updated on 2026-12-11; restart applications to load the updated components. Include affected IIS Express versions installed with Visual Studio in vulnerability inventory. These are source-reported patch details, not checks performed by this tool.

## SIEM use

Import [indicators/iocs.csv](./indicators/iocs.csv) as a lookup/watchlist while preserving `type`, `role`, `confidence`, `source_id` and `context`. Values are refanged for exact searches, **not an instruction to connect to them**. Never turn all rows into a blocklist.

See [SIEM instructions](./siem/README.md) for executable query files, field mappings, telemetry requirements, hash hunting and false-positive guidance.

## Validation and support status

```powershell
.\tests\Run-Tests.ps1
```

Tests use only benign synthetic strings/files and require no Pester installation. They cover parsing, malformed indicator rejection, provenance IDs, token boundaries, Unicode/URL normalization, process relationships, W3C field changes/time windows/error responses, undated evidence and file pivots. They also cover path rejection, ACL evaluation, CSV formula neutralization and DTD rejection. On Windows they additionally verify junction rejection and that the script runs from an administrator-only copy but refuses an Everyone-writable one.

The pure hunting/parser tests have been executed with PowerShell 7 on Linux. **Windows live collection, the Windows-only tests and Windows PowerShell 5.1 have not been executed in this development environment**; the CI workflow runs them on Windows. Test on a representative non-production Windows server before operational deployment. SIEM queries are schema-specific starting points and have not been executed against a live SIEM tenant.

See [source status](./indicators/sources.json) and [version history](./CHANGELOG.md) before relying on coverage. Source pages and infrastructure can change; there is no runtime threat-feed download or automatic update.
