# Changelog

## 1.21 - 2026-12-31

- Added seven deduplicated exact URLs from the current Huntress IOC feed; existing related IPs and hashes remain unchanged. The register contains 963 values. Shared infrastructure and source-specific URLs require context.
- Added a local high-priority Security 4663 `w3wp.exe` / WinSxS / `aspnet_webadmin` / `default.aspx` ReadData finding using `AccessList` rather than an exact access mask; the broader pre-existing access warning is retained. Sentinel labels the narrower lead while keeping its broad query.
- Registered Huntress-authored experimental Sigma and YARA packages as external controls and documented their SACL requirements and limitations. The Sigma carrier-read rule is medium severity; the local High rating is a triage choice. The article returned HTTP 403 and its reported validation/linkage was not independently checked. The packages and SIEM query were not run against production telemetry.
- Added synthetic positive and negative 4663 cases, including combined rights and missing access data. Access alone does not prove execution.

## 1.20 - 2026-12-25

- Audited HTTP HEAD reachability of all 96 registered source URLs and re-read selected primary source content. HEAD success is not a content review; blocked, rate-limited, timed-out, PDF and dynamic pages remain coverage gaps.
- Added 45 deduplicated values: Previdian's mining-worm task, files and mutex names; Elastic WinHost artifacts and a web-root-scoped filename pattern; WithSecure task/payload and network leads; Rapid7 exploit-source IPs and User-Agents; and six HoneyLabs honeypot-source IPs. The register now contains 956 unique values.
- Added Security 4698/4702 correlations requiring `WinDefendUpdate` plus the reported `heal.bat` action or `MyTaska` plus `conhoz.exe`; task names alone are lower-confidence. Names, fingerprints and source IPs require local context; probes do not prove compromise.
- Unqualified mutex names are checked only in the collector's Windows session, with coverage gaps explicitly reported; correlation-only mutexes are warnings, not high-severity proof.
- Added synthetic positive/negative task and file-pattern regression cases; Windows and SIEM deployments remain unverified in this environment.

## 1.19.1 - 2026-12-24

- Added direct IIS-worker process hunting for `NEMESIIS-END`, `NemesIISEND-`, `NEMESIIS-EOF-`, `ENDNMSS` and `__EXIT__`; generic markers are not treated as standalone compromise evidence.
- Consolidated `_vti_<6hex>.aspx`, `fm_<hex>.aspx` and `Core_v<digits>.aspx` file-name hunting under selected web roots and added Sysmon/Defender creator correlations for the default `inetpub\wwwroot` path.
- Documented SentinelOne's conditional app-pool write-access reduction recommendation. No new indicator values; register remains at 911 unique values.
- Added regression cases for all marker strings and filename/path constraints. SIEM detections remain untested against production telemetry.

## 1.19 - 2026-12-24

- Added five exact WithSecure EDR/DeepGuard detection names and the constrained Sophos `o_*` TEMP filename pattern to the indicator register; these require vendor/process telemetry and were not independently tested.
- Expanded local, Sentinel and Elastic Unicode path matching to U+2000-U+200A, U+2029 and U+0085, and added the NCSC cookieless-token/WinSxS/aspnet_webadmin/traversal conjunction.
- Added the Sophos six-character `o_<6>.txt` TEMP file hunt, Sysmon `w3wp.exe` creator correlation, Sysmon 3 `38.33.137.165:21053`, IIS `KH-END` process correlation and TaskScheduler 106 `UpdateIntegrity` lead.
- Added a Defender XDR Exchange EWS app-pool `w3wp.exe` -> `vbc.exe` query. Existing IPs, domains, hashes and artifacts in the supplied report were deduplicated.
- Documented dynamic Polygon EtherHiding, machine-key rotation and the limitation that a negative vulnerability test does not prove patch status. Rules remain untested against production telemetry.
- The register now contains 911 unique values.

## 1.18.1 - 2026-12-24

- Rechecked HarfangLab, Unit 42 and AhnLab: the relay domain, Sorry IP and three exploit-client User-Agents were already registered; no duplicate indicators were added. HarfangLab independently confirms the specific worker's script delivery and exfiltration roles.
- Added a Sysmon 22 exact DNS and outbound Sysmon 3 TCP/80 hunting query, a schema-mapped proxy/TLS template and POST plus `X-Nemesis-Token` correlation for retained custom HTTP headers. Added positive and negative local parser tests.
- Highlighted the existing IIS-to-MSBuild plus DeviceHealth project correlation. Detections are locally derived and not production tested; authorized analysis, scanning or application builds can match. The register remains at 905 unique values.

## 1.18 - 2026-12-23

- Corroborated the already-registered `160.119.71.127` and `/bins/win.exe` URL with Field Effect's second-stage delivery attempt. Added the response marker `X-Nemesis: ok`, contextual `win.exe` filename, and HarfangLab's numeric `nemesis_part_<NN>.txt` temporary-staging pattern. Honeypot telemetry confirms an attempt only, not successful download or execution.
- Added HarfangLab's numeric `nemesis_part_<NN>.txt` temporary-staging pattern and its path-scoped file hunt; added the correlated IIS/PowerShell file-creation behavior to local and Defender XDR hunting.
- Extended Sentinel and Elastic Unicode request detection to U+FF02 (`%EF%BC%82`) and added Sentinel response-header hunting for `X-Nemesis: ok` when custom response-header logging is configured.
- Rechecked Field Effect, Unit 42, Huntress, HarfangLab, SentinelOne, NCSC-NL, Zeek and Wazuh. Unit 42's Sorry/FinalNimAgent/Mallox details and Huntress task artifacts were already represented; Wazuh's vulnerability inventory blind spot is documented. NCSC PDF text extraction failed, so its supplied guidance remains explicitly qualified.
- The register now contains 905 unique values. Detection rules remain hunting leads and are not production-tested.

## 1.17 - 2026-12-23

- Added Unit 42's exact Sorry payload URL and ransom-note SHA-256; the existing beacon IP is also reported as a payload host and exploit source.
- Added Microsoft Autohunt loader/worm hashes and alternate domain, ESET Autohunt SHA-1 and network indicators, AhnLab production attack-source and honeypot download leads, Blackpoint's FleetAgent WebSocket endpoint, and Sophos Sorry and miner indicators. The register now contains 902 unique values.
- Preserved source-IP and generic filename matches as correlation leads. The previously implemented IIS-to-MSBuild rule is not production tested; a negative probe is not evidence that a server is patched or uncompromised.
- Checked reachability of registered source URLs and reviewed selected source content; blocked, rate-limited, timed-out and unreviewed sources remain coverage gaps.

## 1.16 - 2026-12-23

- Added same-worker Defender correlation for `w3wp.exe` -> `vbc.exe`/`csc.exe` followed by a suspicious child process within one second.
- Narrowed the Security 4698 DeviceHealth task detection to the reported task path plus `RegistrationTrigger` and `MSBuild.exe`, while retaining task deletion as a historical lead.
- Added explicit Sysmon correlations for IIS-created `zz_probe.txt`/`win_upd.aspx` under the IIS web root and `C:\Windows\Temp\svchost.exe`, with process/network follow-up guidance.
- Added source-reviewed cloud-credential, process-blind machine-key theft, dynamic Polygon C2, custom-header, unsupported Server 2012/2012 R2, and EtherHiding response context without treating generic artifacts or status 500 as standalone compromise proof.
- The indicator register remains at 876 unique values; the new report details were deduplicated against existing indicators and behavioral rules.

## 1.15 - 2026-12-22

- Added Unit 42's `168.144.137.247` as a correlation-only attack-source observation against an Exchange honeypot during Sorry-ransomware activity. Other supplied IPs, hashes and host artifacts were already represented; the register now contains 876 unique values.

## 1.14 - 2026-12-21

- Added four F5 Labs JA4 fingerprints as correlation indicators and introduced validated `ja4` register support. JA4 matches require TLS telemetry with an exact JA4 field and remain non-exclusive client-profile evidence.
- Added generic CVE-2026-142748 User-Agent pattern hunting and multipart IIS Range-header hunting where extended W3C/WAF/proxy logging retains the fields.
- Documented Akamai Rapid Rule `3000993`, Recorded Future ASI, Velociraptor `Windows.Detection.NemesIIS`, and Field Effect's compromised-server scan warning as controls or response context rather than host indicators.
- Duplicated Defender, Autohunt, `.sorry`, `o_<6>.txt`, N-able, Velociraptor-adjacent and IIS2Bleed values were retained under their existing provenance. The register now contains 875 unique values.

## 1.13 - 2026-12-20

- Added Sophos/Microsoft/Field Effect indicators `193.143.1.163`, `i.vietnam852.com` and `NemesIIS-Audit/1.0`. Existing AhnLab, Sophos, Symantec, CyberAlberta, Unit 42, Microsoft and Elastic values were deduplicated rather than re-imported.
- Added Sophos Edge task correlation (`MicrosoftEdgeUpdateTask<4hex>` plus `run.cmd`), IIS-parent `echo artex-<digits>` command hunting, `autohunt/1.0` plus `/iispost.php`, and HarfangLab's web-root `nms<hex>.txt` output pattern.
- Documented the already-covered AhnLab, Weaxor, PHOENIX, Autohunt, Defender, Elastic, IIS2Bleed and CVE-2026-105519 coverage, including the existing patch and vendor-control caveats.
- The indicator register now contains 871 unique values.

## 1.12 - 2026-12-19

- Added Sophos `Troj/ASPShel-AH`, `Troj/FleetAg-A`, `ATK/RevSocks-D` and `CXmal/KillAV-HU` threat-name indicators, while documenting IPS `67595` and Endpoint IPS `2313414` as vendor controls rather than host indicators.
- Added Field Effect correlations for hexadecimal `X-NemesIIS` request values, `X-Marker: PWNED-...` response values and distributed `/owa/` scanning from `143.244.55.0/24`. The CIDR is a correlation-only range and is not recommended for general blocking.
- Added validated `ipv4_cidr` register support and local TCP/W3C correlation. The register now contains 868 unique values.

## 1.11 - 2026-12-19

- Added local and SIEM correlations for IIS-started PowerShell/PowerShell 7 downloading a `.txt` from a `*.trycloudflare.com` tunnel, the combined WinSxS/`aspnet_webadmin`/Unicode request shape, historical `WinComponent`/`WinUpdate`/`WinWatchdog` task events, and `w3wp.exe` loading DLLs from ASP.NET compilation/startup cache paths.
- Added the ReversingLabs `38.33.137.165:21053` `/Swagger/` Cobalt Strike network correlation. The existing IP and full URLs remain deduplicated; the unverified `38.33.137.28` lead is not imported.
- Documented the December 18-19 ESET, SentinelOne, CrowdStrike and NCSC-NL detections and controls: exact ESET threat names, Agent LSU/Protect requirements, Falcon ASP.NET compilation-content controls, Chisel lateral-movement context, IIS2Bleed exploitation confirmation and the Falcon patch-status dashboard. These vendor controls are not represented as host indicators.
- The indicator register remains at 862 unique values because the verified address, C2 URLs, task names and host artifacts were already present.

## 1.10 - 2026-12-18

- Added 24 new network, hash, User-Agent, task and TEMP-artifact values from Microsoft, AhnLab, Sophos, ReversingLabs and COGNNA. Existing values were deduplicated, and the incorrect Rapid7 `67.220.7.79` row was removed in favor of the already represented `67.220.72.79`.
- Added local and SIEM correlations for `w3wp.exe` launching argument-less `notepad.exe`, Autohunt `WinDefUpd`/`WinDefUpdBoot` tasks, IIS-created `nms`/`nn.txt`/`o`/`e` TEMP artifacts, `Mozilla/5.0` with decoded Unicode request delimiters, and `autohunt/1.0` plus `x.trustx.cc`.
- Classified `Trojan:Win64/Convagent.DA!MTB`, `Trojan:Win64/Convagent.DB!MTB` and `Worm:Win32/IISNemes.A` as Microsoft NemesIIS Defender detections. Documented ESET, Sophos and CrowdStrike threat/control names without claiming unsupported log-field semantics.
- Added the Sophos Weaxor network/process join for Defender XDR and documented the remaining vendor controls: Akamai rule `3009001`, CrowdStrike's machine-key IOA and Recorded Future ASI. Secondary IIS2Bleed exploitation, KEV and Exchange key-reset reporting retains explicit source-confidence caveats.
- The indicator register contains 862 unique values.

## 1.9.4 - 2026-12-16

- Added four new IPv4 indicators and eleven file/task/marker values from Field Effect, HoneyLabs, Huntress, Previdian and Unit 42; reused HoneyLabs IPs were deduplicated. Generic names and completion markers are explicitly correlation-only.
- Added SentinelOne webshell-name, Field Effect TEMP-output/content, Huntress scheduled-task/DLL-load, and Unit 42 PHOENIX persistence/process/network hunting.
- Added `nmsadm` account hunting, Sentinel request/header pivots and Defender XDR hunting for worm-related SMB/RDP/WinRM fan-out and IPdeny-followed web-port scanning. These rules are hunting leads, not production-tested alerts.
- Documented that NCSC-NL's Autohunt worm and Previdian's PHP/NemesIIS mining worm are not established as one campaign; updated source access and confidence caveats.
- The indicator register contains 839 unique values.

## 1.9.3 - 2026-12-15

- Added two IIS2Bleed-related SHA-256 evidence-file correlations and the observed `X-Trace-Id` value; CVE attribution of the files is unconfirmed. Existing HoneyLabs IPs and exploit-client User-Agents were deduplicated.
- Added the six confirmed `Exploit:Script/IISNemes.*` Defender variants and documented the updated CVE-2026-105519 patch/build guidance, including Azure App Service and IIS Express scope.
- Added Sentinel hunting pivots for the reported CVE-2026-105519 request shapes, IIS worker crashes, and the hypothesized Chisel-to-internal-service behavior. These rules require environment-specific validation.
- The indicator register contains 824 unique values.

## 1.9.2 - 2026-12-14

- Added historical detection for Defender Operational 5007 changes whose `New Value` adds the exact reported `C:\ProgramData\netsvc` path exclusion. The active exclusion check remains separate, and authorized policy is explicitly a false-positive case.
- Documented Rapid7 Content Update `1900184066` as an authenticated, OS- and .NET-specific `mscorlib.dll` file-version assessment that does not confirm IIS, ASP.NET activation or runtime compilation. The existing Huntress mining-pool domain and exclusion path were deduplicated.

## 1.9 - 2026-12-14

- Added Field Effect's observed `\inetpub\wwwroot\w<8hex>.aspx` webshell pattern to local file and Sysmon 11 hunting.
- Added Unit 42's `X-ATOUXL` custom request-header pivot where W3C/WAF/proxy telemetry retains the field. Standard IIS W3C logging does not contain arbitrary headers.
- Added Microsoft's `Behavior:Win32/SuspSharePointInstance.G` and `Behavior:Win32/SharePointLoadShell.G` as non-CVE-specific Defender behavior detections, plus four broad Defender XDR IIS alert titles in a separate hunting query.
- No new IP, domain, URL or hash values were identified; the register remains at 821 indicators.

## 1.8 - 2026-12-13

- Added five HoneyLabs sensor-observed source addresses (`189.24.66.66`, `45.67.86.85`, `179.236.99.85`, `150.241.246.7`, `95.135.181.100`) as correlation leads and the `nemesiis-go` exploit-client User-Agent as a scanner indicator.
- Added the Unit 42 strong process correlation `w3wp.exe -> MSBuild.exe`, separate from the existing Huntress DeviceHealth loader rule.
- Added Microsoft's second CVE-2026-105519 Defender signature, `Exploit:Script/IISLeak.A`, under the existing separate `DEFENDER-CVE105519-DETECTION` mapping.
- Documented Talos Snort coverage, IIS2Bleed proxy/bugcheck pivots and Akamai Rapid Rule 3000994 as controls rather than host indicators. Existing TDGate, FinalNimAgent, Mallox and `.sorry` evidence remains deduplicated.
- Register contains 821 indicators.

## 1.7 - 2026-12-13

- Reviewed Huntress's older `_vti_<6hex>.aspx` webshell pattern and added file, IIS-request and Sysmon/SIEM hunting in `aspnet_client`, `system_web`, `Config` and `App_Start`.
- Confirmed `c05.45-39-198-18.sslip.io`, `38.102.85.181` and `129.226.91.205:8081` were already represented in the register; no duplicate rows were added.
- Documented MSRC KB5143580, KB5143584 and KB5143588 mappings and the separate Windows/.NET update plus server-restart requirement for CVE-2026-105519/CVE-2026-142748.
- Register remains at 815 indicators because this update adds behavior rather than new unique network values.

## 1.6 - 2026-12-13

- Added N-able's observed `68.164.5.179`, `proxy2.plexmex1bcd.tech`, embedded `pythonw.exe` path and the stronger `43.163.227.71:443` beacon role. Existing `45.86.68.64/1.ps1` and `NEMESIIS-END` values remain deduplicated under their prior provenance.
- Added Hudson Rock's 10 verified second-workspace SHA-256 values and 11 filenames as **correlation** operator-workspace artifacts. The hashes establish evidence-file identity, not malware or deployment on a victim server.
- Added custom-header detection for SANS ISC's `X-Cmd` technique when IIS/WAF/proxy telemetry retains that field. A header by itself is not compromise proof, and standard IIS W3C logging does not record it.
- Added Defender Operational 1116/1117 classification for six Microsoft CVE-2026-142748 signatures. The `CVE-2026-145705.FA!MTB` signature and ThreatID `2147984083` are labelled IIS2Bleed and kept separate from NemesIIS.
- Added cloud-credential `findstr.exe` hunts for AWS access-key variable names and N-able's embedded-Python/public-Ethereum-RPC correlation. Public RPC providers are not imported as blocklist IoCs.
- Register contains 815 indicators.

## 1.5 - 2026-12-12

- SOCRadar IOC Radar import: 3 IPs, 2 domains and 10 unique SHA-256 values after cross-register deduplication. They remain correlation hunting leads; the eleventh hash was already attributed to Talos, and the two CVE rows are not host indicators.
- Added Huntress Update #8 ransomware indicators: the beacon address, `FileEncryptor20.dll`, staging and task filenames, `.sorry`/`.tmpab`/`.tmpac` extensions, `Global\WinSingle`, and `DeviceHealth_*` directory and marker patterns.
- Detect the `\Microsoft\Windows\DeviceHealth\` scheduled-task path in current tasks and Security 4698/4699, MSBuild launched with a DeviceHealth `project.xml`, the active mutex, ransomware extensions and staging patterns.
- Add the Huntress network beacon correlation `GET /favicon.ico` with Host `google.com` and a `Chrome-` User-Agent prefix.
- Add DeviceHealth MSBuild/task and beacon correlations to the Sentinel, Defender, Splunk and Elastic SIEM queries.
- Document Cloudflare's CVE-2026-105519 emergency WAF rule suffixes as mitigation controls, not IoCs.
- Register contains 791 indicators. The SOCRadar report's full 18-row table is now covered: all 16 technical indicators and both CVE references were reviewed, with the one pre-existing hash retained under its selected Talos provenance.

## 1.4 - 2026-12-12

- Read Sysmon event 7 for `w3wp.exe` only, using an XPath query filter. Report modules loaded from user-writable staging directories, and state in `.compiled` findings whether the linked `App_Web_*` assembly was loaded.
- Add a `sha1` indicator type. `-HashFiles` now also computes SHA-1 when the register contains SHA-1 values, using prebuilt lookup tables.
- Replace per-indicator regex matching with one compiled regex per indicator type, so text matching stays fast with hundreds of indicators.
- Import a curated copy of Sophos' NemesIIS IoC list and SecurityHQ's additional exploit source; add `NEMESIISEND9F3A`, `nem_<8 hex>.txt` and `nms<digits>.txt` output pivots and reflective-loader request markers.
- Add SOCRadar's staging-server indicators (9 IPv4, 11 SHA-256, host artifacts and the `X-NemesIIS` header marker).
- Detect `.q7x` pages, hidden pages in web roots, `web.config` files that register non-standard extensions as ASP.NET pages, and webshell requests with `p=` plus `c=whoami`/`c=host`/`c=mk`. The Sentinel IIS query also covers the webshell requests.
- Reviewed Microsoft's ARTEX and compile/load/child-process guidance, ACSC's three-CVE advisory and machine-key rotation recommendation, and Divert Counter-Recon's original report.
- Added three explicitly described ransomware/XMRig deployment SHA-256 indicators from Divert as single-source reported-malicious artifacts. Left its unmapped IP list and sensitive recovery/controller material out of the register.
- Clarified Microsoft endpoint and CVE-2026-105519 request correlations, their telemetry requirements, false-positive caveats and the local hunter's coverage boundary.
- Register contains 732 indicators. Document curation and exclusions in `IOCS.md` and `sources.json`.

## 1.3 - 2026-12-11

- Added a content check for ASP.NET `.compiled` records in Temporary ASP.NET Files, ported from Elastic's VB directive-breakout YARA rule. Hits are `High` findings with the linked `App_Web_*` assembly and API annotations, and work without IIS logs.
- Added a local-account check for the `svc32` and `svc_iis<6 hex>` backdoor administrators reported by Acronis.
- Added process markers `__NEM_` (MyCERT), `__NO_WEBCONFIG__` (Elastic), `NEMESIISvbs` (Symantec), and `NEM_C2`/`nemesis_part_` (Acronis).
- Added 89 source-verified indicators from Elastic, Blackpoint, Acronis, Symantec and MyCERT: 45 IPv4, 10 domains, 24 SHA-256, plus file paths, a filename and markers.
- Recorded reviewed, unavailable and excluded sources and values in `sources.json` and `IOCS.md`.

## 1.2 - 2026-12-10

- Added 15 exploit-source IPv4 indicators: 10 from Previdian's primary honeypot report, 4 Defused Cyber addresses available only via RedEye (weaker provenance, documented), and 1 from Coralogix/Snowbit.
- Added a `user_agent` indicator type with Previdian's exploit-client User-Agents, and the `X-Marker`/`hackedhacked` proof-of-execution markers.
- Parse HTTP.sys HTTPERR logs by default (`cs-uri` field), since many rejected attempts only appear there.
- Added the `IIS-REQUEST-COOKIELESS` rule for Corelight's cookieless-session rewrite shape.
- Read Application event 1309 for the ASP.NET *leading ..* traversal error, which occurs after injected code has already run.
- Scan both .NET 4 Temporary ASP.NET Files directories by default and flag recent `App_Web_*.dll`/`.vb` compilation artifacts.
- Preserve unnamed, positional event data (needed for ASP.NET events).
- Sentinel and Elastic IIS queries now include exploit-client User-Agents; Sentinel also flags cookieless shapes.
- Recorded additional reviewed and unavailable sources in `sources.json`.

## 1.1 - 2026-12-10

Security hardening after a code review. No backdoor, network access or execution of collected data was found.

- Validate every directory before access. UNC, device, relative and unexpanded paths, non-fixed drives and link/junction components are reported as gaps. This prevents planted IIS log/web-root configuration from causing SMB credential leakage.
- Refuse to import the module or write reports when untrusted principals can modify the tool, its parent directories or the report parent directory.
- Store default reports below the tool's own `reports` directory and apply an explicit Administrators/SYSTEM/current-user ACL to each report directory.
- Neutralize spreadsheet formula prefixes in `findings.csv` and `coverage.csv`; `report.json` keeps original values.
- Parse event XML with DTD processing prohibited, cap per-finding evidence at 8,192 characters, and check reported file paths without following links.
- Pin the CI checkout action to a commit SHA, and add tests for path, ACL, CSV and DTD handling.

## 1.0 - 2026-12-10

- Added a standalone Windows PowerShell live hunter for CVE-2026-142748.
- Added explicit findings, coverage gaps, per-section error isolation and JSON/CSV reports.
- Added local process/network, event-log, W3C request, file/hash and persistence checks.
- Added source-attributed IoCs with scanner, correlation, reported-malicious and legitimate-binary distinctions.
- Reviewed supplied sources and additional eSentire/Elastic reporting; recorded unavailable sources without inventing evidence.
- Added Defender XDR, Sentinel, Splunk and Elastic SIEM hunting queries and integration guidance.
- Added dependency-free synthetic regression tests; Windows live execution and SIEM tenant validation remain outstanding.
