# NemesIIS indicator reference

Selected source content reviewed **2026-12-31**; the earlier 2026-12-25 audit included HTTP HEAD reachability checks. Scope: **CVE-2026-142748**, classic ASP.NET on .NET Framework under IIS. This is a curated hunting dataset, not an exhaustive feed, attribution statement or permanent blocklist.

## Machine-readable register

[indicators/iocs.csv](./indicators/iocs.csv) is the single source of indicator values used by the script and intended for SIEM lookups. [indicators/sources.json](./indicators/sources.json) maps every `source_id` to a URL, review date and source-access status.

CSV columns:

| Column | Meaning |
| --- | --- |
| `type` | `ipv4`, `ipv4_cidr`, `domain`, `url`, `sha256`, `sha1`, `ja4`, `filename`, `filepath`, `task`, `registry_value`, `marker`, `user_agent`, `extension`, `mutex`, `directory_pattern`, `filename_pattern` |
| `value` | Literal refanged value, or one of the documented narrow `*` patterns |
| `role` | Publisher-reported role or correlation purpose |
| `confidence` | Interpretation category below, not a numerical certainty score |
| `source_id` | Source of this exact row; other reporting may corroborate it |
| `context` | Ports, filenames, observed/attempted use and cautions |

Categories:

- **reported-malicious**: publisher links it to payload delivery, C2 or malicious artifacts. Still validate direction, timing and host context.
- **correlation**: source/probe IP, generic artifact, dual-use tool or other contextual lead.
- **scanner**: identified scanner or IIS probing; not evidence of malicious intent or successful compromise.
- **legitimate-binary**: a legitimate signed binary used in a reported attack chain. Do not equate its hash with malware.

The register stores one row per type/value, selecting a specific source rather than copying all corroborating reports. It does not assert first/last observation times or that all rows remain active.

## Source and detection update 2026-12-31 (1.21)

- Re-read the current [Huntress IOC feed](https://raw.githubusercontent.com/huntresslabs/threat-intel/main/2026/2026-12/20261210_IoC_NemesIIS.csv), selected Rapid7 and Elastic post-exploitation reporting, and the two supplied rule packages. Seven previously unregistered exact Huntress-feed URLs were added: one `netsrv.exe` miner URL, four `nms_stage.exe` C2 endpoints, and two specific R2 bucket URLs. The corresponding hosts and relevant hashes were already registered. The R2 URLs are correlation-only; do not block the shared provider. The security-research domain and potentially victim-specific paths were excluded. The register now contains **963 unique values**. These are new to this register, not necessarily newly published or still active.
- Security event 4663: the local `IIS-WINSXS-WEBADMIN-READ` finding requires `w3wp.exe`, a WinSxS path containing `aspnet_webadmin` and ending in `default.aspx`, and `AccessList` containing `%%4416` (ReadData), including combined rights. The older broader `IIS-WINSXS-ACCESS` warning remains for matching WinSxS paths without all those conditions. Sentinel retains the broad pivot and labels the narrower read in `HuntContext`. The local High severity is a triage priority, not an execution verdict; the published Sigma carrier rule itself is **medium**, experimental.
- Coverage requires success auditing under **Object Access > Audit File System** and a success ReadData SACL on the relevant WinSxS carrier files before activity. Forward raw `AccessList` values; localized/rendered or omitted fields can prevent a match. Legitimate use or testing of the legacy ASP.NET Web Administration Tool can match. Event 4663 alone does not establish successful compilation, execution or compromise; absence of a match does not establish safety.
- The [Huntress-authored Sigma package](https://gist.github.com/4ndr3w6/f145c029cba3dadc64c6caeb9c4357f1) also includes code-generation write and ordered 10-second logon-context correlation rules. Its write rule additionally needs WriteData/AppendData success SACLs on the ASP.NET code-generation roots. The [Huntress-authored YARA package](https://gist.github.com/4ndr3w6/d9fbb54f63a38c32ba7817ac47c531b8) covers generated VB source and a PoC-specific compiled .NET assembly. These are external detection controls, not indicators; neither package was run or independently validated here, and the local collector does not execute them. They can support investigation without suspicious child processes, but transient or deleted artifacts and custom compilation roots limit coverage.
- Direct retrieval of the supplied Huntress article returned HTTP 403, so the supplied claim that it links and validates these rules was not independently verified. The accessible packages identify their author as Huntress Labs. The separate Elastic `.compiled` hunt is not an implementation of the Huntress YARA package. Only selected registered sources were reread; source reachability was not comprehensively rechecked.

## Source audit and IoC refresh 2026-12-25 (1.20)

- **Source coverage:** all 96 registered URLs were checked with HTTP HEAD; the final run returned 74 HTTP 200, 15 HTTP 403, one HTTP 404, two HTTP 429 and four connection/time-out failures. HEAD is only a reachability check, not proof the article was read; status and access can vary between requests and retrieval methods. Five PDFs were identified by HEAD and require separate content extraction; do not treat their 200 status as a content review. Selected primary articles and CSV feeds were actually retrieved and compared, not every accessible page exhaustively re-reviewed.
- **Previdian mining worm:** `WinDefendUpdate` runs `C:\Windows\Temp\heal.bat` on a 12-minute schedule; `worm.ps1`, `wm-srv.ps1`, `mirrors.txt`, `nem_parent.txt`, `xm.exe` and `xm.log` are reported in Windows Temp, with mutex names `NemSrvV1`/`NemWormV4`. Generic names are correlation-only. The source also saw PHP exploit attempts; these artifacts do not identify which vulnerability provided entry. The source does not establish that this is Microsoft's Autohunt worm.
- **Elastic WinHost:** `WinHostUpdate`, `WinHostBoot`, `WindowsTask`, `whsvc.bat`, `whdl_curl.log` and the `WinHost` Run value are correlation leads. The `settings_prod_*.aspx` filename pattern is restricted locally to selected web roots and requires a nonempty suffix. The registry-value row supports manual investigation; the live Run-key check currently matches only the `WinComponent` value name directly.
- **WithSecure:** `MyTaska` executing `C:\Windows\Temp\conhoz.exe`, `upsupx3.exe`, `WHDL_ps_wget` and selected reported payload infrastructure are added. Security task history correlates the first name and action; current task-name matches still need action and owner review. Shared wildcard-DNS hosts are matched narrowly and are not blanket block recommendations.
- **Rapid7 and HoneyLabs:** three attack-source IPs, four exploit-client User-Agents and six sensor-observed source IPs were absent and are added as correlation-only. IPs can be reassigned or used for authorized testing. HoneyLabs interactions are honeypot observations, not proof of compromise on a production host; the sensor page is a rolling snapshot.
- **Namespaces and review:** unqualified mutex names are searched only in the session running the collector; other sessions/namespaces may be missed. `TryOpenExisting` does not identify a process or prove compromise. The source does not specify the two Previdian names' namespaces.
- **Source conflict:** Datadog's retrieved article says the December 10 Windows out-of-band update supersedes the December 8 .NET Framework update. Microsoft's own security guidance says the Windows IIS update for CVE-2026-105519 and the .NET Framework fix for CVE-2026-142748 address separate vulnerabilities and must both be installed where applicable. Follow the authoritative current Microsoft matrix and restart guidance; do not infer that the Windows-only update fixes both.
- The 45 additions increase the register to **956 unique values**. Existing Microsoft Autohunt SHA-256/SHA-1 values, known Cobalt Strike infrastructure, Datadog hashes and known shared domains remain deduplicated. Alerts and local hunts are investigative leads, not production-tested rules.

## Corroboration and detection coverage 2026-12-24 (1.18.1)

- HarfangLab case 2 independently confirms that the already-registered `nemesis-relay.infraestrutura-dab.workers.dev` distributed `nc.ps1` and served as an exfiltration relay. Match the exact DNS name, parsed proxy host or TLS SNI, not the shared `workers.dev` parent. Its credential stealer used HTTP POST with an `X-Nemesis-Token` header; this is a locally derived hunting correlation and authorized analysis can match. TLS inspection and explicit custom-header logging are required; default IIS W3C does not retain the header, and inbound IIS logs do not establish outbound exfiltration. Raw retained HTTP evidence may contain sensitive tokens.
- Unit 42 independently corroborates the existing `198.211.104.54` as Sorry payload infrastructure and encryptor communication, as well as an exploit source. Search outbound TCP/80 separately from inbound source activity. `w3wp.exe -> MSBuild.exe` and the narrower `DeviceHealth_*\project.xml` pattern are already implemented; custom application builds can match and a missing command line does not exclude execution.
- AhnLab observed `nemesiis-go`, `nemesiis/2.0` and `nemesiis-cve-2026-142748-poc` in honeypot requests. All are already in the register and existing IIS searches; authorized scanners can produce the same strings and a match does not prove compromise.
- These are additions to coverage against available historical reporting, not new observations. Queries and detection correlations are not production tested; the register remains at **905 unique values**.

## Indicator refresh 2026-12-23 (1.18)
- Field Effect's current campaign write-up reports a second-stage attempt to stop an existing `win.exe`, download `http://160.119.71.127/bins/win.exe` to a user temporary directory, and start it. The IP and exact URL were already registered from AhnLab; Field Effect's report corroborates the delivery context. Its honeypot confirms an attempt only—not a successful download or execution. `win.exe` is a generic filename and remains correlation-only. Hunt for `w3wp.exe` → PowerShell plus `win.exe` creation under a temporary path and related outbound traffic; filename alone is not a compromise verdict.
- Field Effect's `X-Nemesis: ok` is a response-header execution-check indicator. It requires extended HTTP response-header logging and is a correlation lead; a marker response does not establish a successful download or later stage. Default IIS W3C logging does not capture arbitrary response headers.
- HarfangLab documents `%TEMP%\nemesis_part_<NN>.txt` as a fallback for staged exfiltration data. The local filename pattern is constrained to numeric suffixes under temporary directories; generic filename matches still require process, request and timeline context.
- SentinelOne's `%EF%BC%82`/U+FF02 is included in Sentinel and Elastic request hunts alongside U+201C/U+201D/U+2028. The local request detector already recognizes U+FF02. Legitimate Unicode URLs and authorized scanning remain false-positive cases.
- The Zeek `initconf/nemesiis` package adds a published network-detection implementation with broader separator and decoding coverage. It requires Zeek 8.1.1+, cleartext HTTP and correct local-network/proxy configuration; it is not locally tested. Wazuh confirms its vulnerability detection does not identify this .NET Framework CVE because the framework is treated as an OS component; do not infer patch status from missing CVE findings.
- Unit 42's Sorry indicators and TDGate/FinalNimAgent/Mallox reporting, Huntress' UpdateIntegrity artifacts, and HarfangLab's `win_upd.aspx`/`zz_probe.txt` were already represented. NCSC PDF page 3 could not be text-extracted during this review; the supplied combined URI guidance is already implemented, but exact publication date remains unverified.

The register now contains **905 unique values**.

## Findings and detection coverage 2026-12-24 (1.19)

- The newly supplied SHA-256 `f004643fe2538eae4051661e0a567498d46c81c934bf0e0a8ea2ed454e39cc41`, distribution/C2 addresses `149.104.111.71`, `38.33.137.165:21053`, `168.144.137.247`, `198.211.104.54`, domain names `888317.xyz` and `179.43.175.22.nip.io`, `C:\Windows\Temp\svchost.exe`, `datacheck.js`, `mrmcoreR.dll`, `UpdateIntegrity`, `KH-END`, `kh_of*` and `kh_ef*` artifacts were already represented. They remain deduplicated; honeypot/source observations and generic names still need host and timeline context.
- Added five exact WithSecure detection names to the search vocabulary: EDR `W3Wp Cmd Dump Web Config`, `W3Wp Cmd Exploit Probe Or Readback`, `Set Command Arithmetic Operation`; DeepGuard `Exploit:W32/NemesIIS.A!DeepGuard` and `Exploit:W32/W3WPLaunch.A!DeepGuard`. These are vendor detection labels, not locally tested signatures, and require matching WithSecure telemetry.
- Added the Sophos `o_<6 characters>.txt` Windows Temp file-name/path hunt and the Sysmon 11 creator correlation for `w3wp.exe`. The local live file scan cannot recover a historical creator process; use Sysmon/EDR process telemetry for that join. Generic TEMP files can match.
- Expanded Unicode path hunting to U+2000–U+200A, U+2028/U+2029 and U+0085, retaining Unicode quote plus traversal conjunctions in local, Sentinel and Elastic searches. Added NCSC's combined `/(X(XA))/` + WinSxS + `aspnet_webadmin` + traversal shape. These rules are not production tested; authorized scanning and legitimate Unicode paths can match. The published Zeek package itself is not installed or tested here.
- Added Huntress' Exchange EWS `MSExchangeServicesAppPool` `w3wp.exe` → `vbc.exe` Defender XDR query. Normal ASP.NET compilation is a known false positive. Sentinel also accepts TaskScheduler Operational event 106 for `UpdateIntegrity` as a task-name-only lead; correlate the action with `datacheck.js`. Existing Security 4698/4702 rules require the task/content pair.
- Extended Sysmon hunts for outbound `38.33.137.165:21053` and IIS-created `C:\Windows\Temp\o_<6 characters>.txt`; correlate the network event with `/Swagger/` proxy/HTTP paths. Added IIS-to-`cmd.exe` plus `KH-END` marker hunting, but stdout/stderr redirection and the `NMS-` host/user/architecture identifier require local event-field mapping and are not represented as a standalone rule.
- Datadog's EtherHiding C2 via Polygon is dynamic; a static domain indicator is not sufficient. Run-key and scheduled-task persistence require registry/task telemetry. Keep the existing `C:\Windows\Temp\svchost.exe` finding contextual and not equivalent to the legitimate System32 binary.
- Verify the applicable installed .NET KB and completed server restart directly. Attackers can disable the vulnerable path without patching, so a negative vulnerability test is not patch evidence. After investigation and patching, rotate ASP.NET machine keys and exposed secrets as incident response requires.
- Exact supplied IoCs and behavior reports not identified as genuinely new were not duplicated. These are additions against available report history, not claims that each source was newly published. Detection rules are not production tested.

The register now contains **911 unique values**.

## Detection coverage 2026-12-24 14:46 CET (1.19.1)

- The five supplied completion strings were already present individually or as reported marker values. Added a contextual `IIS-COMPLETION-MARKER` process hunt for `NEMESIIS-END`, `NemesIISEND-`, `NEMESIIS-EOF-`, `ENDNMSS` and `__EXIT__` only when the process parent is `w3wp.exe`. `__EXIT__` is generic and is not a standalone compromise indicator; authorized tests and legitimate scripts can produce markers.
- The `_vti_<6hex>.aspx`, `fm_<hex>.aspx` and `Core_v<digits>.aspx` patterns were already represented. Local web-root inventory now consolidates them into one filename finding across selected roots; Sentinel Sysmon 11 and Defender XDR hunts additionally require `w3wp.exe` as creator and the default `inetpub\wwwroot` path. Adapt SIEM path filters to custom web roots. Legitimate application deployments can match.
- SentinelOne recommends removing application-pool write access to web roots where the application and deployment model allow it. Validate app behavior first; use a controlled deployment identity where feasible. This is a risk-reduction measure, not a patch or proof that a host is clean.
- No new indicator values were added; the register remains at **911 unique values**. Source details are against available reporting history, not necessarily newly published. Detection rules are not production tested.

## Indicator refresh 2026-12-23 (1.17)

- Unit 42's exact `http://198.211.104.54/data.js` payload URL and `c172cb49d6d903249d222772f912abe5b8f0334d402eb0a7f8011ad4c949a7fe` ransom-note SHA-256 are added. The note hash identifies a document, not a ransomware executable. The existing IP is also reported as an exploit source and payload host; search outbound TCP 80 as well as inbound request telemetry. The loader header varies between runs and default IIS logging does not capture arbitrary headers.
- Microsoft reports four SHA-256 values for the Autohunt loader/worm and `i.zhzy999.net` as an alternate loader host. ESET reports two SHA-1 values for `sihosts.exe` and `iis.exe`, plus `ftp.jiancai008.com` without a specific infrastructure role. SHA-1 is useful for hunting, not a collision-resistant proof of file identity.
- AhnLab reports five additional attack-source addresses and `k72c0254d.aspx` in a production incident, as well as three exact payload/bootstrap URLs in honeypot activity. Source addresses and the webshell filename are correlation leads, not automatic blocking or proof of compromise. AhnLab also reports the bootstrap in IIS-worker telemetry.
- Blackpoint reports `wss://179.43.175.22.nip.io/agent` as an embedded FleetAgent endpoint. The already-listed underlying IP, hostname and TDGate worker domain remain deduplicated; shared wildcard DNS requires context.
- Sophos's updated feed identifies hashes for Sorry's encrypted `payload.dat`, decrypted `FileEncryptor20.dll`, an MSBuild loader variant and a miner. A miner payload IP and URL are correlation leads; victim-specific `/p/installed/` paths and entries lacking sufficient context are not imported.
- `w3wp.exe -> MSBuild.exe` is already implemented as a strong but untested hunting correlation; legitimate web application build processes can match. Unit 42 observed operators suppressing or blocking the exploit path without installing the fix: a negative vulnerability probe does not establish patch status or absence of compromise.
- All unique source URLs were checked for reachability; selected source content was reviewed and compared with the register, but not every accessible page was exhaustively re-extracted. HTTP 200 alone does not establish usable source content. Some sources returned 403/429 or timed out; prior review dates for those sources were not refreshed.

The register now contains **902 unique values**.

## Indicators and controls added 2026-12-21

- F5 Labs adds four JA4 fingerprints: `t13d251100_b78ed14e2fd0_d7f602814a2d`, `t13d131000_f57a46bbacb6_e7c285222651`, `t13d301200_1d37bd780c83_ecd0401ec68b` and `t13d191000_9dc949149365_e7c285222651`. They are **correlation** values, not exclusive malware fingerprints. Match exact values only in telemetry that explicitly exposes JA4.
- CyberAlberta's generic `cve[-_]?2026[-_]?142748` User-Agent family is implemented as a request pattern; authorized testing can match. Exact exploit-client values remain deduplicated in the register.
- Elastic's multipart Range-header lead is reported from `cs(Range)`/`cs-range` or equivalent extended HTTP telemetry when at least two byte ranges occur. Ordinary IIS W3C logging does not contain the request Range header, and an isolated multipart request is not proof of IIS2Bleed exploitation.
- Akamai Rapid Rule `3000993`, Recorded Future Attack Surface Intelligence, and Velociraptor `Windows.Detection.NemesIIS` are documented controls rather than host indicators. Velociraptor's `AuthBypassLogs`, `CompiledPages`, `CodeGenYara` and `CompromiseLevel` concepts are separate NemesIIS/CVE-2026-105519 triage controls and are not emulated by this repository.
- Defender names, Autohunt values, `.sorry`, `o_<6>.txt`, `888317.xyz`, N-able infrastructure and existing IIS2Bleed/patch guidance were already represented. Field Effect's report that operators can disable the exploit path is retained as response guidance: a negative scan is not proof of patching or absence of compromise.

## Indicator added 2026-12-22

- Unit 42 reports `168.144.137.247` as an attack source observed against an Exchange honeypot during Sorry-ransomware activity. It is recorded as a **correlation** lead; honeypot observation does not establish production compromise or justify blanket blocking.
- Other supplied network and host indicators were already represented in the register, including the Talos delivery host, the HarfangLab webshell/probe names, N-able ARTEX infrastructure and hash, and Unit 42's `198.211.104.54`.

The register now contains **876 unique values**.

## Findings reviewed 2026-12-23

- Huntress's DeviceHealth detection remains represented by the `DeviceHealth_*` directory, `DeviceHealth_marker_*.txt`, `.tmpab` and `.tmpac` rows. Historical Security 4698 is now narrowed to a DeviceHealth task path containing both `RegistrationTrigger` and `MSBuild.exe`; legitimate administrative tasks remain a false-positive case. Security 4699 deletion events retain the path-only historical pivot.
- Unit 42's PHOENIX `preStartInitList.web`, `iisexpress_worker.exe` miner masquerade and ASP.NET-cache DLL-load pivots were already present. The file/process/network controls remain leads because ordinary ASP.NET compilation can use the same cache locations.
- HarfangLab's `zz_probe.txt` and `win_upd.aspx` values are already in the register. Sysmon 11 now reports them as a higher-value correlation only when `w3wp.exe` creates the file below `\inetpub\wwwroot\`; legitimate write tests and deployment updates can match.
- Field Effect's custom `X-C`, `X-Cmd`, `X-NT` and `X-NemesIIS` request-header behavior is implemented where WAF/proxy/custom W3C logging retains the field. `X-NemesIIS` is restricted to hexadecimal values; all arbitrary headers require non-default logging and are not compromise proof. Existing HTTP 500 and latency pivots remain insufficient without endpoint correlation.
- Datadog's `C:\Windows\Temp\svchost.exe` is retained as an exact file/process lead and correlated with process execution and network follow-up. EtherHiding C2 can be resolved dynamically through Polygon, so static domain lists alone are incomplete.
- SentinelOne's 13-request machine-key theft demonstrates a process-blind scenario without a command shell. Investigators must retain HTTP/WAF evidence and include identity and cloud-credential review rather than requiring endpoint process telemetry.
- Lupovis's PowerShell credential-stealer analysis adds Cloudflare Workers/cloud-identity context. The existing IIS-to-PowerShell `*.trycloudflare.com` download correlation remains a behavioral lead, not a claim that the parent service is malicious.
- Artemis's `w3wp.exe -> vbc.exe|csc.exe -> shell` sequence is now represented in Defender XDR as a same-worker, one-second correlation. Normal compilation and authorized scripts can match.
- Sophos's report that Windows Server 2012/2012 R2 are affected without an available security update is retained as unverified response guidance pending MSRC cross-checking. Prioritize isolation or migration; do not report unsupported systems as patched.

## Indicators and correlations added 2026-12-20

- Sophos ransomware reporting adds `193.143.1.163` as reported-malicious communication infrastructure. `192.163.172.224` and `45.39.198.18` were already represented and remain deduplicated.
- Microsoft campaign infrastructure adds `i.vietnam852.com`. Existing `x.trustx.cc`, `site.jiancai008.com`, `103.169.206.73` and `177.104.169.18` rows, plus exact Defender names and Autohunt tasks, remain single source-selected rows.
- Field Effect adds the `NemesIIS-Audit/1.0` reconnaissance User-Agent. Existing `nemesiis/2.0` and `NemesIIS-Auditor/1.0` values remain distinct because their exact strings differ; `nemesiis/2.0 (CVE-2026-142748)` is covered by the existing `nemesiis/2.0` substring semantics and is not duplicated.
- Sophos's `MicrosoftEdgeUpdateTask<4hex>` plus `run.cmd` is a combined scheduled-task correlation, not a task-name-only indicator. The IIS-parent `echo artex-<digits>` command is a separate high-confidence correlation and can still match authorized testing.
- Microsoft Autohunt network hunting now combines `autohunt/1.0` with `/iispost.php`; the existing `autohunt/1.0` plus `x.trustx.cc` correlation remains available.
- HarfangLab's `nms<hex>.txt` pattern is limited to selected web roots and reported as a process/timeline lead. Generic `nms` TEMP output remains separately correlated with IIS ancestry.
- AhnLab IPs, `nemesiis/2.0`, `nms`/`nn.txt`, AhnLab and CyberAlberta source addresses, hashes and Unit 42 account/PHOENIX behavior were already present. Existing IIS2Bleed rules, Akamai controls, CVE-2026-105519 `WebResource.axd` guidance and patch/machine-key caveats are retained without duplicate indicators.

The register now contains **871 unique values**.

## Correlations and detections added 2026-12-19 12:46

- Sophos IPS signature `67595` is also represented in existing Talos/Snort control documentation, and Endpoint IPS signature `2313414` is documented as a vendor-confirmed control. Their numeric values are not imported as host indicators. Exact Sophos malware names `Troj/ASPShel-AH`, `Troj/FleetAg-A`, `ATK/RevSocks-D` and `CXmal/KillAV-HU` are imported as `marker` values.
- Field Effect's `X-NemesIIS` request-header behavior is narrowed locally and in Sentinel to hexadecimal values. Existing generic header-name matching remains available for forensic text, but the behavioral rule requires a valid hexadecimal value and can still match authorized security scanners.
- The response-header correlation requires `X-Marker` to begin with `PWNED-`. It is retained as `Warning`/medium-confidence because the report describes intended response logic rather than confirmed successful execution.
- `143.244.55.0/24` is stored as the validated `ipv4_cidr` type. Local hunting combines membership with `/owa/` request paths and reports active connections as range correlation. It is not used as a blanket blocklist subnet; two exact addresses from that range remain separately attributed to AhnLab.

The register now contains **868 unique values**.

## Correlations and controls added 2026-12-19

- Huntress's reported IIS-to-PowerShell Cloudflare-tunnel chain is correlated locally and in Defender/Sentinel/Splunk: `w3wp.exe` must directly launch `powershell.exe` or `pwsh.exe`, and the command line must contain a `*.trycloudflare.com` host, a `.txt` path and a download primitive. Successful in-memory execution is not established by a process match; legitimate Cloudflare tunnels can also match.
- Huntress's `198.211.104.54`, `GET /favicon.ico`, Host `google.com`, and `Chrome-` User-Agent correlation, plus the `UpdateIntegrity`/`datacheck.js` task pair, were already represented. The local hunter and SIEM queries retain the combined conditions rather than treating each value as a standalone verdict.
- ESET's exact threat names `Win64/Agent.MCC` and `Win64/TrojanDownloader.Agent.DRN` are documented as high-confidence vendor vocabulary. No generic ESET event-field mapping was supplied, so the repository does not claim a production-tested ESET query for them.
- The Unit 42 `w3wp.exe -> MSBuild.exe` relation and ARTEX task names were already present. Historical Security 4698/4702 searches now explicitly report `WinComponent`, `WinUpdate` and `WinWatchdog`; legitimate update tasks remain a false-positive case.
- SentinelOne's supplied control guidance requires Agent LSU for campaign-specific detections and Protect mode for automatic mitigation. It also confirms Chisel lateral movement toward private LDAP, Kerberos, Global Catalog and SMB services. The Chisel query remains an inferred behavior hunt.
- CrowdStrike's guidance covers ASP.NET `.vb` and `.compiled` inspection when **On-Write Suspicious File Content Visibility** is enabled. Its `NemesIIS Patch Status dashboard` is a patch-exposure control, not a host IoC. The local hunter separately reads `.compiled` records but does not emulate CrowdStrike's platform control.
- The PHOENIX persistence correlation now includes `w3wp.exe` loading a DLL from `Temporary ASP.NET Files` or `ASPNET_Cache`, alongside `preStartInitList.web` changes and startup of `iisexpress_worker.exe`. Each telemetry point remains an independent lead; normal ASP.NET compilation can match.
- ReversingLabs's `38.33.137.165:21053` `/Swagger/` behavior is a combined destination/port/URI correlation. The IP and exact Cobalt Strike URLs were already in the register; `38.33.137.28` is omitted because it is unverified.
- The combined WinSxS, `aspnet_webadmin`, and URL-decoded/decoded U+201C, U+201D or U+2028 marker shape is implemented as a request lead. Unicode characters alone can be legitimate.
- NCSC-NL's confirmation of Microsoft-registered IIS2Bleed exploitation is retained as separate CVE-2026-145705 context and does not merge that vulnerability into the NemesIIS register.

The register at that point contained **862 unique values**; the later 1.12 update above adds the new CIDR, threat names and response prefix.

## Indicators and detections added 2026-12-18

The register adds 24 unique values and removes the incorrect Rapid7 `67.220.7.79` entry. The corrected `67.220.72.79` value was already present from eSentire and remains a single row:

- Microsoft: `103.169.206.73` and `i.jiancai008.com` for malware distribution; `177.104.169.18`, `site.jiancai008.com` and `x.trustx.cc` for reporting infrastructure. Correlate `autohunt/1.0` with the latter host rather than treating the User-Agent as standalone compromise proof.
- AhnLab: payload/script hosts `160.30.50.123` and `160.119.71.127`; TCP 6488 C2 `77.239.124.139`; command-activity sources `85.155.14.97`, `91.92.47.16`, `160.30.50.119`, `143.244.55.21` and `143.244.55.251`; the `nemesiis/2.0` request User-Agent; and TEMP names `nms` and `nn.txt`. The generic file names require IIS process and timeline correlation.
- Sophos: `192.163.172.224` in observed Weaxor follow-on activity. The local hunter reports `w3wp.exe` launching argument-less `notepad.exe` as a high-value process lead; [defender-weaxor.kql](./siem/defender-weaxor.kql) requires that process to contact the reported address.
- ReversingLabs: two campaign PowerShell dropper SHA-256 values, `82467fa1aa78855efa7a82b6592481c5e249bd8aa6fc5a11a85177f0ddbf4836` and `52cd6909d06b3fb07bb8bbde54ec317463051f2c937cc425d7fd12be9ae533c9`. The existing `38.33.137.165:21053` `/Swagger/` Cobalt Strike URLs remain deduplicated.
- COGNNA: exact `C:\Windows\Temp\o` and `C:\Windows\Temp\e` artifacts. Because these names are generic, the Sysmon correlation requires `w3wp.exe` as the file creator; standalone file-name matches are investigation leads only.
- Microsoft campaign names: scheduled tasks `WinDefUpd` and `WinDefUpdBoot`; Defender detections `Trojan:Win64/Convagent.DA!MTB`, `Trojan:Win64/Convagent.DB!MTB` and `Worm:Win32/IISNemes.A`. Historical task hunts require SYSTEM context in Sentinel; current-task inventory still requires verification of owner and action.

Additional vendor names are retained as log-search vocabulary rather than host-indicator rows: ESET `Win64/Agent.MCC` and `Win64/TrojanDownloader.Agent.DRN`, and Sophos `Troj/Mallox-F` and `Troj/Weaxor-A`. Exact ESET/Sophos ingestion fields and false-positive behavior were not documented in the supplied material.

The IIS W3C correlation for ReversingLabs' PoC observation requires exact User-Agent `Mozilla/5.0` plus a decoded U+201C, U+201D or U+2028 character in the URI. It is not a confirmed attack-only signature and was not production tested. Microsoft's Defender detection text `Trojan:Win64/Convagent.DA!MTB` and `Trojan:Win64/Convagent.DB!MTB` describes campaign loaders, not the CVE exploit itself.

Related controls and response guidance are documented without adding them as IoCs:

- CrowdStrike Falcon IOA `Web Server Machine Key Harvesting` monitors IIS-process searches for `machineKey` and `AutoGenKeys`.
- Akamai App & API Protector Rapid Rule `3009001` is vendor-confirmed edge protection for CVE-2026-105519; existing rule `3000994` remains the IIS2Bleed control.
- Recorded Future Attack Surface Intelligence offers non-destructive vulnerable-server signatures; internal matching criteria were not supplied.
- Microsoft reportedly observed export of an Exchange Server Auth Certificate with its private key, but exact CVE attribution was not established. Its `Reset-ExchangeAspNetKeys.ps1` guidance is a response aid, reportedly tested only on Exchange SE RTM/CU1 and not a substitute for preserving evidence or validating Exchange 2016/2019.
- SecurityWeek and BleepingComputer are secondary sources for reported IIS2Bleed in-the-wild/CISA KEV developments. Primary Microsoft and CISA confirmation was not directly verified in this run.
- NCSC-NL recommends assuming compromise after delayed patching of internet-exposed hosts and investigating lateral movement when a compromised host was not DMZ-isolated. A negative vulnerability scan is insufficient if attackers disabled the exploitation path after compromise.

The register now contains **862 unique values**.

## Huntress webshell pattern and MSRC update guidance added 2026-12-13

Huntress documents `_vti_[0-9a-fA-F]{6}.aspx` webshells in the directories `aspnet_client`, `system_web`, `Config` and `App_Start`. The local file hunter and IIS-log parser now report this narrow path combination, and the SIEM queries include Sysmon 11 `TargetFilename` and IIS `cs-uri-stem` pivots. Legitimate ASP.NET files with similar names are possible, so matches require file-content, request, process and timeline correlation.

The separately reported network values were already present: `c05.45-39-198-18.sslip.io`, `38.102.85.181`, and `129.226.91.205` with port 8081. They remain single deduplicated rows.

MSRC's 12 December update confirms KB5143580 for Windows Server 2025, KB5143584 for Windows Server 2022 including Hotpatch, and KB5143588 for Windows Server 2025 Hotpatch. The December 10 Windows update for CVE-2026-105519 and the December 8 .NET Framework update for CVE-2026-142748 are separate and both must be installed where applicable. A completed full server restart is required; restarting IIS or recycling application pools is insufficient. Follow the package-specific instructions for Hotpatch systems.

## Behavioral detections added 2026-12-14

The supplied updates add no unique IP, domain, URL or hash indicators. The register therefore remains at 821 rows. Rapid7's `1900184066` vulnerability content is documented as an OS- and .NET-specific authenticated `mscorlib.dll` file-version assessment; it deliberately does not establish that IIS is installed, classic ASP.NET is enabled or runtime compilation is allowed. A vulnerable-component finding must therefore be separated from a confirmed exposed attack surface.

Four behavior pivots are covered:

- Field Effect's observed webshell filename shape `w[0-9a-f]{8}.aspx` under `\inetpub\wwwroot\` is available to the local file hunter and the Sysmon 11 query. The name and path are correlation evidence; legitimate application files can have the same shape.
- Unit 42's custom HTTP header `X-ATOUXL` is hunted where IIS/WAF/proxy logging explicitly retains it. Standard IIS W3C fields do not contain arbitrary request headers, and an observed header is not compromise proof.
- Microsoft's behavior names `Behavior:Win32/SuspSharePointInstance.G` and `Behavior:Win32/SharePointLoadShell.G` are mapped separately from CVE-specific signatures. The Defender alert titles `Possible IIS compromise`, `Suspicious IIS worker process behavior`, `IIS worker process loaded suspicious .NET assembly` and `Possible IIS web shell` are broad hunting leads and are kept in a dedicated query rather than the host-indicator register.
- Huntress's `td-pool-01.f1push-eino.workers.dev` `/pool` mining destination and `C:\ProgramData\netsvc` exclusion attempt were already present. The local hunter and Sentinel now detect Defender Operational event 5007 only when `New Value` contains `Exclusions\Paths` and the exact reported directory. Current exclusion state is still checked separately; authorized policy can match both controls.

ARTEX, `w3wp.exe -> MSBuild.exe`, repeated `vbc.exe`/`App_Web_*` compilation correlation, `AutoGenKeys`, TDGate, FinalNimAgent, Mallox and `.sorry` were already represented and are not duplicated.

## Findings reviewed 2026-12-15

HoneyLabs' updated counts did not add indicators: `150.241.246.7` (339 honeypot sessions; last observed 2026-12-14 17:42 UTC) and `45.67.86.85` (505 sessions; last observed 05:35 UTC) were already registered as correlation leads. The `nemesiis-go` and `nemesiis-cve-2026-142748-poc` User-Agents were also already registered and are covered by the IIS W3C SIEM query. Honeypot activity is not evidence of production compromise; authorized testing can produce these User-Agents.

Ben Young's IIS2Bleed-related report adds two SHA-256 values for `s.aspx` and `vnrr0x.aspx`, plus the `X-Trace-Id` value `8620796c23fe3517f5235d17db347aff`. The hashes identify reported evidence samples and are recorded as correlation only: CVE-specific attribution and malware status are unconfirmed. The header value appeared in blocked attempts; hunt it only in retained WAF/proxy/custom-header telemetry, since standard IIS W3C logging does not store arbitrary headers. A match can result from authorized testing.

Microsoft's six `Exploit:Script/IISNemes.*` variants (`A!gen`, `A!exchg`, `A!sp`, `BB`, `BC`, `BD`) are now mapped to NemesIIS Defender events. The independent CVE-2026-105519 patch update records Canadian corrected minimum Windows Server builds (2016 `14393.9784`, 2019 `17763.9625`, 2022 `20348.6019`, 2025 `26100.34034`), the Azure App Service Windows platform update on December 11 (application restart required), and the need to inventory affected Visual Studio/IIS Express installations. These details do not alter the separate Windows and .NET update requirements.

SentinelOne's December 14 update says campaign-specific detections require Agent LSU and automatic blocking requires Protect mode. It confirms Chisel tunneling and internal LDAP, Kerberos, Global Catalog and SMB discovery. The `chisel.exe` plus destination-port query is an inferred hunt, not a vendor detection or confirmed NemesIIS-specific rule; authorized tunneling can match. Huntress's `findstr.exe` searches for AWS credentials, `machineKey` and database secrets in web roots informed a process pivot; authorized secret audits can match. Microsoft-reported IIS process failures should be correlated with suspicious requests and WAS 5011, since ordinary worker crashes are common. CERT-In's IIS2Bleed probing and Weaxor reporting are retained as campaign context only; successful exploitation and CVE-specific ransomware attribution are not established. Microsoft's observed ARTEX use remains a TTP, not a new IoC.

## Findings reviewed 2026-12-16

The register adds four new IPv4 values from updated honeypot and campaign reporting: `198.46.87.192`, `162.243.23.150` and `218.255.96.245` are **correlation** leads for observed probes/attempts, while `156.246.93.111` is a reported `install.ps1` delivery host. `189.24.66.66` and `179.236.99.85` were already present and were not duplicated. HoneyLabs observations represent honeypot activity, not production compromise or reliable attacker identity.

Additional file/task/marker values are recorded with their source-specific context:

- `run.bat`, `datacheck.js`, `mrmcoreR.dll`, `preStartInitList.web`, `iisexpress_worker.exe`, and the `UpdateIntegrity` task are **correlation** artifacts. The possible Pikabot attribution for the task/DLL activity is unconfirmed; `run.bat` is low specificity.
- `kh_of*` and `kh_ef*` are reported temporary-output prefixes, not standalone indicators. The local hunter limits them to TEMP paths and inspects `KH-END` only in matching files up to 1 MiB. `NEMESIIS-EOF-` is a reported completion-marker prefix; `__EXIT__` is low specificity, is excluded from automatic text findings and must never be treated as standalone compromise evidence. SentinelOne's direct page returned HTTP 429; its newly supplied details remain unverified here.
- Unit 42's PHOENIX account describes ASP.NET compilation-cache startup persistence through `preStartInitList.web`, a camouflaged `ASPNET_Cache\iisexpress_worker.exe`, and XMRig behavior. The process/file/network and DLL-load pivots are correlation leads; verify file provenance, process lineage and normal application behavior.

The local request hunter and SIEM queries add `/ClientWebServic/` and `.aspz` scan pivots; Defender XDR hunting covers SMB/RDP/WinRM fan-out and IPdeny connections followed by web-port scanning. DNS-only IPdeny lookups require separately ingested DNS telemetry. These behaviors are hunting guidance, not production-tested alert rules. IPdeny is legitimate, and broad outbound connections can be authorized administration or scanning. The NCSC-NL `NemesIIS Autohunt` worm and Previdian's PHP/NemesIIS Monero-mining worm remain separate reports; available evidence does not establish that they are the same campaign.

Unit 42-reported custom headers (`X-BEEWOS`, `X-XPRKPD`, `X-JBWHIR`) and Field Effect headers (`X-C`, `X-NT`) are searchable only when custom W3C/WAF/proxy fields preserve them. Standard IIS W3C logging does not retain arbitrary headers. A supplied Health-ISAC PDF could not be text-extracted during review, so no additional claims from that document are treated as verified here.

## HoneyLabs and detection coverage added 2026-12-13

Five updated HoneyLabs sensor source addresses are added as **correlation** leads: `189.24.66.66`, `45.67.86.85`, `179.236.99.85`, `150.241.246.7` and `95.135.181.100`. The `nemesiis-go` User-Agent is a scanner indicator. Exact User-Agent matching is preferred in SIEMs; authorized vulnerability testing can produce the same value.

Unit 42's `w3wp.exe -> MSBuild.exe` observation is implemented as a strong process correlation (`IIS-MSBUILD-CHILD`) while preserving the narrower Huntress DeviceHealth `project.xml` rule. TDGate/`td-agent`, FinalNimAgent, Mallox and `.sorry` were already represented and were not duplicated. A `.sorry` event should be correlated with broad file creation and IIS-origin process activity rather than treated as ransomware proof on its own.

Microsoft's `Exploit:Script/IISLeak.A` is mapped to CVE-2026-105519 alongside `Exploit:Win32/IISMemLeak.BT`; neither is classified as NemesIIS. Akamai Rapid Rule `3000994` and the Talos Snort rule IDs are temporary detection/mitigation controls, not host indicators:

- NemesIIS: Snort 2 `67593`, `67594`, `67595`; Snort 3 `67593`, `67594`, `301786`, `301787`.
- IIS2Bleed: Snort 3 `301788`.

For IIS2Bleed, the existing short-name `404 -> 206` correlation remains separate from NemesIIS. Talos additionally recommends proxy-response hunting for malformed multipart 206 `Content-Range` values whose end is lower than the start, and repeated Windows bugcheck 1001 stop code `0x3B` correlated with HTTP.sys. CERT-EU's temporary measure is to disable HTTP/2 and HTTP/3 in HTTP.sys, restart, and accept the compatibility impact (including gRPC); blocking `~` alone is insufficient.

## Indicators and detections added 2026-12-13

Hudson Rock's second-operation report publishes ten SHA-256 values for recovered operator-workspace evidence files and names eleven files in that workspace. Both sets are imported as **correlation** only: `batch_nemesis.py`, `refresh_shells.py`, `nemesis_hits.tsv`, `nemesis_results.tsv`, `nemesis_shells.tsv`, `shells_detail.tsv`, `nemesis_refresh.tsv`, `refresh_loop.log`, `nemesis.log`, `deliver.log` and `deliver_loop.log`. The hashes identify the published evidence copies; they do not establish that any file is malware or present on a compromised IIS server. No victim domain, retained identity or webshell route from the report is imported. The SOCRadar Radar record's additional non-hash row is a CVE reference, which is not a host indicator.

N-able adds `proxy2.plexmex1bcd.tech`, `68.164.5.179`, the exact embedded-Python path `C:\Windows\TEMP\EdgeComponentStaging\python-3.11.7-embed-amd64\pythonw.exe`, and stronger role context for the existing `43.163.227.71` beacon. `http://45.86.68.64/1.ps1` and the `NEMESIIS-END` marker were already present and are not duplicated. N-able's public Ethereum RPC services (`eth.drpc.org`, `rpc.flashbots.net`, `rpc.mevblocker.io` and `eth.merkle.io`) are legitimate shared services, so SIEM queries treat Python communication with them as process-origin correlation rather than network block indicators.

SANS ISC's `X-Cmd` observation is represented as `IIS-X-CMD-REQUEST` only when a custom IIS, WAF or proxy field preserves that request header. Standard IIS W3C logging omits it. A match alone does not prove command execution.

Microsoft Defender Security Intelligence update `1.465.58.0` adds six severe NemesIIS signatures. The local hunter maps Operational events 1116/1117 for the exact names to `DEFENDER-NEMESIIS-DETECTION`. `Exploit:Python/CVE-2026-145705.FA!MTB`, ThreatID `2147984083`, maps separately to `DEFENDER-IIS2BLEED-DETECTION` and must not be treated as a NemesIIS signature. Authorized exploit testing can produce the same detections.

The PowerShell text hunter uses case-insensitive literal matching with IP/domain/hash/name token boundaries and URL terminators. Only the explicitly labeled `staging-prefix` URL permits an arbitrary suffix. SIEM field comparisons should respect the source system's URL path case semantics.

Pattern types use only narrow `*` suffix wildcards from source-observed paths or names. They are applied to local file metadata, not used as general-purpose regular expressions.

## Ransomware indicators added 2026-12-12

Huntress Update #8 links the following activity to ransomware deployed after observed NemesIIS exploitation, rather than treating it as a universal exploit signature:

- Beacon destination `198.211.104.54`, correlated with `GET /favicon.ico`, Host `google.com` and a User-Agent beginning `Chrome-`.
- `FileEncryptor20.dll`, `payload.dat`, `project.xml` and `task.xml`; the latter three names are generic and are correlation leads.
- Encrypted-file extension `.sorry` and temporary extensions `.tmpab` and `.tmpac`.
- Mutex `Global\WinSingle`.
- Per-task `C:\ProgramData\DeviceHealth_*` staging directories, `DeviceHealth_marker_*.txt` marker files and scheduled tasks below `\Microsoft\Windows\DeviceHealth\`.

The local collector checks active mutexes, current task paths, Security 4698/4699 task telemetry, MSBuild command lines and file/directory patterns. Source verification and subsequent host/network correlation are still required.

The supplied PDF captures the complete SOCRadar IOC Radar table. It contains 3 IPs, 2 domains, 11 SHA-256 values and 2 CVE references. All 16 technical indicators are now represented as correlation hunting leads, with source scores and First Seen dates retained in `context`. One SHA-256 value (`b67e9477...28ec6a`) was already in the register from Talos and keeps that selected provenance rather than becoming a duplicate. The CVE references `CVE-2026-105519` and `CVE-2026-142748` describe vulnerabilities, so they are not imported as observable host indicators.

Cloudflare's emergency WAF rule suffixes `c34e398f` (Free) and `53d12139` (Managed) mitigate CVE-2026-105519 and are documented as controls, not added as NemesIIS host indicators.

## Priority network pivots

These are explanatory highlights; use the CSV for the full selected set.

| Value | Reported context | Source |
| --- | --- | --- |
| `38.33.137.165` | Stager at 30858 and Cobalt Strike beacon at 21053; additional stager ports in Bitdefender's report | Rapid7; Bitdefender |
| `38.33.137.163`, `38.33.137.145` | Additional staging infrastructure and rotating ports | Bitdefender CSV |
| `149.104.111.71` | `x` PowerShell loader, `nw.exe` TDGate payload | Field Effect; Huntress; eSentire |
| `179.43.175.22`, `179.43.175.22.nip.io` | Archive and agent delivery associated with attempted persistence | Field Effect |
| `45.248.9.172:8518` | Attempted `cve.exe` delivery, blocked in observed environments | Field Effect |
| `45.86.68.64` | `1.ps1` script delivery | Field Effect |
| `212.83.162.37` | Executable disguised as `band.png`, saved as Public-profile `nvm.exe` | Bitdefender CSV |
| `132.243.175.158:8008` | FinalNimAgent payload delivery | Huntress CSV |
| `129.226.91.205:8081` | PowerShell reverse-shell destination | Huntress |
| `45.39.198.18`, `c05.45-39-198-18.sslip.io` | Loader host and reported C2 | Huntress |
| `kaquanhao.oss-cn-hongkong.aliyuncs.com` | Specific NukeRAT download host | Huntress |
| `888317.xyz` | TDGate C2 reported in Field Effect's analysis | Field Effect, crediting Blackpoint |

Shared services need narrow matching:

- Match the specific Cloudflare R2 bucket/Worker, Aliyun hostname, `nip.io` and `sslip.io` subdomain in the CSV, **not their parent provider domains**.
- `https://filebin.net/nemesiis2026/` is a reported folder prefix; do not classify all Filebin traffic as malicious.
- `gulf.moneroocean.stream` is a shared mining-pool address embedded in a reported payload, not proof of NemesIIS exploitation.
- Source IPs can be reassigned, shared or associated with authorized research. Correlate inbound requests and endpoint execution; a source-IP match is not a compromise verdict.
- Do not infer subnets or add addresses by correcting a suspected typo.

## Exploit-source honeypot observations

Added 2026-12-10 from honeypot and MDR reporting. All are **correlation** sources for inbound request logs, not blocklist entries or compromise verdicts. Previdian reports that the payloads it captured only returned proof-of-execution markers, with no operating-system commands or malware downloads.

| Values | Source and caveat |
| --- | --- |
| `192.236.152.52`, `23.95.230.28`, `188.253.112.109`, `47.103.211.180`, `69.48.229.121`, `69.8.136.156`, `92.118.204.235`, `146.0.236.50`, `43.167.217.64`, `146.70.14.25` | Previdian primary report: 10 of 16 observed honeypot source addresses, 9 December |
| `110.235.49.92`, `138.19.117.245`, `89.117.1.18`, `153.56.255.240` | Attributed to Defused Cyber SharePoint/Exchange honeypots **via RedEye only**. Defused's own publication was not located, so these have weaker provenance |
| `209.126.125.36` | Coralogix/Snowbit exploit source. Coralogix's other seven addresses were already in the register from Rapid7/eSentire |

Exploit-client User-Agents (Previdian): `nemesiis-cve-2026-142748-poc` (the public PoC client, also listed by Coralogix) and the substring `Nemesiis-Auditor/1.0`. Previdian also lists the `X-Marker` header name and the `hackedhacked` value as proof-of-execution markers. They can appear in the request payload or the response. Authorized vulnerability testing with the same public tools produces identical matches.

An unverified secondary report circulated these four Defused addresses with a Twitter mirror as its only citation; that mirror contained no IP addresses. The register cites the RedEye article instead, which was the only located text containing them.

## Post-exploitation infrastructure added 2026-12-11

From primary reports by Elastic Security Labs (post-exploitation hunting), Blackpoint Cyber, Acronis TRU and Symantec. Every added value was checked programmatically against the text of the article it is attributed to.

- **Elastic:** payload hosts for loader chains (`186.240.199.73`, `177.231.251.14`, `130.12.182.25`, `69.48.229.90`, `144.208.127.163`, `162.35.108.23`, `182.255.88.100`, `2.57.122.129`, `149.104.111.81`), `localaiphotoshop.com`, a specific IPFS gateway subdomain, eleven payload hashes (six of them blocked from executing) and the `__NO_WEBCONFIG__` marker.
- **Blackpoint:** 17 exploit-source addresses and the FleetAgent V8 / `avkiller_2d.zip` hashes.
- **Acronis:** operator exploit sources, C2 for an infostealer, the PsRun loader and WDSEnum side-loading, `nms` collector relays, miner and driver hashes, and backdoor account names.
- **Symantec:** PowerShell stager and c2py implant infrastructure and hashes, plus three scanner addresses.

Blackpoint lists exploit-source IPs without per-address context, so they are **correlation** only. BYOVD driver hashes are correlation or legitimate-binary because vulnerable signed drivers are not malicious by themselves. `un.info.np` is probably a compromised legitimate site.

## Sophos IoC list and further reporting added 2026-12-11

The register imports a curated copy of Sophos' [NemesIIS IoC CSV](https://github.com/sophoslabs/IoCs/blob/master/NemesIIS_IOCs_Dec2026.csv) as source `sophos-csv`:

- Rows Sophos notes only as "From Sophos telemetry" have no stated role. They are **correlation**, not reported-malicious, because the list mixes exploit sources, payload hosts and likely compromised legitimate sites (for example a government subdomain and several small-business domains).
- SHA-1 hashes are imported with their Sophos notes. Dual-use tools (Potato privilege-escalation tools, MeshAgent, gs-netcat) are correlation.
- Full URLs with a path are imported as literal URLs. Their non-shared hosts are also added as correlation host indicators, because the hunter's text matching and most SIEM network tables see hosts rather than full URLs.
- **Not imported:** placeholder URLs (`<x>`, `<victim site>`, `{...}`, truncated `...`), the link-local cloud metadata address, documentation-range addresses (`192.0.2.0/24`), path-less URLs, hosts of shared services (Pastebin, GitHub, catbox, filebin, temp.sh, tmpfiles, webhook.site), and the two `command_line` rows, whose behaviors are already covered by markers and process rules.

Also added: SecurityHQ's medium-confidence exploit source `45.136.184.135` (its high-confidence address was already present), and Sophos' `NEMESIISEND9F3A` marker with `nem_<8 hex>.txt` output files. Unit 42's December 11 update describes reflective .NET loaders (`Reflection.Assembly.Load`, `Assembly.LoadFile`) carried in the exploit request; these are now VB-code evidence in the request rule.

A SANS ISC diary reported a malware upload from one source IP, but the diary was behind a captcha and the address was seen only in a search snippet, so it is not imported.

## Microsoft, ACSC and Divert reporting reviewed 2026-12-12

Microsoft's December 11 guidance confirms observed ARTEX use in CVE-2026-142748 attacks. Its endpoint hunt correlates, within the same IIS worker, ASP.NET compilation (`vbc.exe`, `csc.exe` or an `App_Web_*.dll` load) with an unexpected child process within one second. This is a high-value correlation, not a standalone verdict: normal ASP.NET compilation can match. Microsoft's Defender query uses process and image-load telemetry; Sysmon Event ID 1 and 7 can provide analogous events when configured. The local hunter does not implement this timed correlation.

For CVE-2026-105519, Microsoft recommends reviewing IIS request telemetry for cookieless `(X(` and traversal shapes, including `WebResource.axd` access, and correlating with unexpected protected-page access, IIS errors or crashes. The request may leave no on-disk artifact. This is related context only; the register and hunter remain focused on CVE-2026-142748 and do not claim to implement Microsoft's full detection query.

The ACSC's December 11 alert covers CVE-2026-142748, CVE-2026-105519 and CVE-2026-145705, and strongly recommends precautionary ASP.NET machine-key rotation. This broad mitigation advice does not merge CVE-2026-145705 into this NemesIIS indicator set. Coordinate key changes across farm nodes and validate application impact; Microsoft's detailed guidance distinguishes precautionary rotation from replacing keys after suspected or confirmed compromise.

Divert Counter-Recon's December 11 report attributes a ransomware and XMRig deployment chain to its reported NemesIIS investigation. Three SHA-256 values with explicit artifact roles are imported as **reported-malicious**: the NMS1/.nmss master ransomware script, the normalized XMRig deployment script and its `mine.cmd` bootstrap. This remains a single-publisher report and has not been independently corroborated. The published XMRig executable is legitimate dual-use software and is not labeled malware. Divert's large unmapped IP list is deliberately not imported because its public article does not connect each address to a role or service; credentials, recovery material and controller details are also excluded.

## SOCRadar staging-server investigation added 2026-12-11

SOCRadar's report on a campaign against US government IIS servers was read via an Internet Archive copy, because the site returned HTTP 403. An external summary stated that SOCRadar's IP addresses were masked; the article's IoC table lists them in full, and all nine are imported.

- **Network:** nine staging and payload servers, including two linked to ARTEX use and one to the Lattice C2 framework, plus a Lattice C2 panel.
- **Files:** eleven SHA-256 values. Public privilege-escalation tools (EfsPotato, PrintSpoofer, PrintNotifyPotato, named-pipe impersonation tools) and the public `nemesiis.py` exploit are **correlation**; the operator's webshell dropper and exploit variant are reported-malicious.
- **Host artifacts:** hidden webshell, loader DLLs and staging files at exact paths; names are random per host, so the hunter also flags hidden pages and `.q7x` files in web roots.
- **Webshell persistence:** `web.config` changes registering `.q7x` as an ASP.NET page, so shells do not end in `.aspx`. The hunter reports any non-standard extension mapped to `PageBuildProvider` or `PageHandlerFactory`.
- **IIS logs:** webshell requests carrying `p=` with `c=whoami`, `c=host` or `c=mk`, and the public PoC User-Agent (already present).
- **Not imported:** the generic response strings `WOK`, `NOAUTO`, `VK=` and `DK=`, which would produce false positives. The response header `X-NemesIIS` is added as a marker.

IIS2Bleed (CVE-2026-145705) scanning reported by Previdian via The Hacker News concerns a separate vulnerability and is not imported.

## Talos and Huntress re-reads added 2026-12-11

- **Talos** added an IOC list to its advisory after the first review. It is imported as source `talos`: listed addresses are correlation, full payload URLs are reported-malicious, and their hosts are added as correlation. URLs on GitHub, filebin and catbox are excluded because the hosts are shared services. Talos also documents the `NemesIISEND-9c1f` and `NEMESIIS-DL:` markers and machineKey extraction through .NET reflection (`ValidationKeyInternal`/`DecryptionKeyInternal`), which the process rules now detect.
- **Huntress** added `nms_stage.exe` and its C2 (`194.36.178.241`, `193.239.166.54:81`) and the hash of `1.ps1` to its IoC file.
- A secondary summary reported the mining pool as `td-pool-01.f1push-eino.staff.dev`. Huntress' article and IoC file both say `td-pool-01.f1push-eino.workers.dev`, which was already in the register; the `staff.dev` variant is a transcription error and is not imported.

## IIS2Bleed (CVE-2026-145705) checks added 2026-12-12

IIS2Bleed is a separate HTTP.sys out-of-bounds read, fixed by the December 2026 Windows update rather than the .NET update. It matters here because its published chain leaks `web.config` and an explicit machineKey, the same end state NemesIIS operators pursue. Sources: the researchers' write-up (iis2bleed.com), Equixly, Elastic's detection rule and CERT-EU.

- **Log correlation:** a 404 on an 8.3 short name such as `WEB~1.CON` (Win32 status 0, meaning the short name exists) followed within 30 seconds by a 206 from the same client and server. A 206 with Win32 status 998 (`ERROR_NOACCESS`) is the over-read itself and is reported as `High`; without it the pair is a pivot. Short-name 404s alone are common scanner noise.
- **Crash path:** bugcheck 0x3B (or 0x12E with fragment caching) in the System log. Many other faults produce the same codes.
- **No IP indicators.** Previdian reports 61 probing attempts from 7 addresses (via The Hacker News), but no addresses were published in readable text. None are added to the register.
- CVE-2026-105519 is covered separately; see the next section.

## CVE-2026-105519 checks added 2026-12-12

CVE-2026-105519 is an IIS path-equivalence bug (CWE-41) that lets an unauthenticated request reach content protected by ASP.NET Forms authentication rules. Microsoft fixed it out of band on 10 December 2026 and confirms exploitation. Equixly diffed the update and reproduced the bypass: the cookieless rewriting in `aspnet_filter.dll` leaves a stale query pointer, which is also the start of the NemesIIS chain. Neither Microsoft nor Equixly published the request, addresses or hashes.

- **Log correlation (`CVE105519-AUTHZ-BYPASS`):** 302, 401 or 403 on a path, then 200 with an empty `cs-username` on a different spelling of the same path, from the same client to the same server within 15 minutes.
- **Cookieless tokens (`CVE105519-COOKIELESS-TOKEN`):** `(S(`, `(X(`, `(A(` or `(F(` in request paths; `.ashx` requests carrying them are `High`. Requests matching the NemesIIS stale-query shape are reported once, as `IIS-REQUEST-COOKIELESS`.
- **Exposure inventory:** web.config files enabling Forms authentication and files denying anonymous users. Equixly's host guidance (w3wp children such as `cmd.exe`, `powershell.exe`, `whoami`, `certutil`; new `.aspx`, `.ashx`, `.config` files under web roots) is already covered by the NemesIIS process and file rules.
- **Microsoft Defender names:** Microsoft's guidance lists the antivirus signature `Exploit:Win32/IISMemLeak.BT` and broad MDE alert titles such as "IIS worker process loaded suspicious .NET assembly" and "Possible IIS web shell". Search Defender alert history for them; titles are not CVE-specific indicators.
- **Vendor review:** mnemonic, Truesec, Aviatrix, Orca, Dynatrace, Acronis, FortiGuard (IPS signatures 63842 and 64189 only), SOC Prime, Tenable and Unit 42 add no new IPs, hashes or log patterns for CVE-2026-145705 or CVE-2026-105519. Akamai, Dark Reading, Armis and Sophos were not readable.

## Request-layer behaviors

Sources: Huntress, eSentire, Elastic, Unit 42, Corelight, Coralogix.

- Multi-dot path segments such as `/.../`, often with long padding.
- WinSxS ASP.NET WebAdmin `default.aspx` paths.
- URL-encoded U+201C/U+201D quotation marks (`%E2%80%9C`, `%E2%80%9D`), fullwidth U+FF02 (`%EF%BC%82`) and U+2028 line separator (`%E2%80%A8`).
- VB directive/initializer fragments such as `Shared Sub New`, `#Const`, `HttpContext.Current` or `WScript.Shell`, in an abnormal request path.
- Cookieless-session tokens such as `/(X(A))/` combined with a `..` segment directly before `?` (Corelight's stale-query-pointer shape), a line separator, Unicode quote or VB code. These are reported as a separate, lower-specificity `IIS-REQUEST-COOKIELESS` rule because the shape also covers probing and source-code disclosure, not only the full RCE chain.
- Many attempts are rejected by HTTP.sys and only appear in `HTTPERR` logs (Coralogix).
- Campaign markers and retrieval of temporary output files may occur in request paths or process telemetry.

The PowerShell request predicate combines traversal/WinSxS with delimiter or VB-code evidence. A WinSxS target without those features is returned as a lower-specificity pivot. Cookieless shapes are reported only when no stronger rule matched. It decodes percent encoding twice, case-insensitively matches predicates, and does not apply status-code or latency thresholds. It is not a full implementation of a vendor WAF, Corelight or Elastic detection rule.

Log truncation, alternate encodings, different target files and payload variants can evade this predicate. Raw log lines are retained in findings; normalized text is used only for matching.

## Endpoint behaviors and prerequisites

Sources: Huntress, Rapid7, CrowdStrike, Field Effect, eSentire.

| Pivot | Caveat |
| --- | --- |
| `w3wp.exe` starts `vbc.exe`, often in pairs in Huntress telemetry | Normal ASP.NET compilation can do this. Pair counting is not implemented. Correlate request and process timelines. |
| Same-worker compile/load plus unexpected child process within about 10 seconds | Microsoft Defender's December 11 correlation for CVE-2026-142748. Normal ASP.NET compilation can match; validate against request logs. Sysmon Event ID 1 (process creation) and 7 (image load) are useful only if collected and retained. The local hunter does not implement the timed correlation. |
| IIS worker starts `cmd.exe`, PowerShell/SQL PowerShell, discovery tools or `certutil.exe` | Some applications legitimately spawn tools. Direct-parent checks miss shell grandchildren and in-process payloads. |
| `findstr` searches for `machineKey`; registry queries target `AutoGenKeys` | Investigate especially beneath IIS ancestry. Administrative investigations can match. The tool does not read key material. |
| `C:\Windows\Temp\svchost.exe --bypass` or `--nosb` | Distinguish from the real Windows service host and other legitimate locations. |
| `w3wp.exe` accesses WinSxS `default.aspx` in Security 4663 | Requires file-system auditing and a pre-existing SACL for the desired access. File access is not proof of execution. |
| PowerShell script blocks reference payload infrastructure or key discovery | 4104 must already have been enabled; logging is not retroactive and blocks may be fragmented. |
| New web pages/handlers/configuration in actual web roots | Check all applications and virtual directories, not only the default site. Legitimate deployments produce false positives; timestamps may be forged. |
| Application event 1309 with *Cannot use a leading .. to exit above the top directory* | Coralogix: injected code runs before ASP.NET throws this error, so a hit does not mean the attempt failed. Treat as potential compromise. |
| New `App_Web_*.dll` or `.vb` files in Temporary ASP.NET Files | Coralogix: in-process exploitation leaves compilation artifacts even without child processes. Normal first-request compilation also creates them. |
| Sysmon 7: `w3wp.exe` loads a module from `C:\Users\Public`, `C:\Windows\Temp`, non-Microsoft `C:\ProgramData` or a user `Temp` directory | Elastic and Symantec report side-loaded DLLs (for example `sspicli.dll`, `WINMM.dll`) in such directories. Requires Sysmon 7 to be logged for `w3wp.exe`. |
| `.compiled` record whose `virtualPath` contains a quote-like character, `,<number>)` and a line separator | Elastic: VB directive breakout preserved in the ASP.NET compilation cache, detectable without IIS logs. Lab result 8 of 8 exploit artifacts and 0 of 8 benign controls; not a production false-positive estimate. Preserve the record and its linked assembly before clearing the cache. An empty result after cache cleanup is inconclusive. |
| Local users `svc32` or `svc_iis<6 hex>` | Acronis: backdoor administrator accounts. Name match only. |

Security 4688 needs process-creation auditing, and its command line needs the separate command-line inclusion policy. Sysmon must have captured the relevant event types before the incident. Lack of those logs cannot be repaired by running the script later.

## Files and persistence

Generic names are correlation-only. Compare hashes where available and preserve artifacts before remediation.

- Temporary output: `o_` + six alphanumeric characters + `.txt`; `nmx_` + eight hex characters + `.txt`; `n` + seven/eight digits + `.txt`; `KB` + digits + `.tmp`. The helper checks names, not file contents.
- Reported payload names include `m15.dll`, `gp.exe`, `nm-helper.exe`, `netsvc.exe`, `netsrv.exe`, `FinalNimAgent.exe` and `iis2.exe`. Some are memory-only or deleted after use.
- Field Effect reports attempted web shells named `w` + eight hex characters + `.aspx`, but random names change. The helper flags recent web artifacts rather than relying solely on this name.
- Field Effect's Variant E includes `C:\ProgramData\winsvc.exe`, `WinComponent` Run values, an all-users `WinComponent.lnk`, and tasks `WinComponent`, `WinUpdate`, `WinWatchdog`.
- `WINMM.dll` beside a legitimate signed `zoom.exe` in a temporary directory is a side-loading context. The CSV's Zoom hash is **legitimate-binary**, not standalone malware.
- Huntress reports Defender exclusion attempts for `C:\ProgramData\netsvc`.

The CSV includes SHA-256 pivots for the Wmdrb stager, Mallox-detected sample, TDGate artifacts, FinalNimAgent, miners, web shell, scripts and side-loading artifacts. A hash associates a sample, not the initial exploit used to deliver it. The same tools and infrastructure may appear in unrelated intrusions.

## Curation decisions and limitations

- **No template campaign indicators were copied.** Only source domains and the general defensive workflow informed research.
- **No IIS2Bleed exploit-source or infrastructure set is merged into NemesIIS.** The two Ben Young SHA-256 values are retained as correlation-only evidence-file identities with CVE-specific attribution explicitly unconfirmed.
- **No guessed repairs:** Rapid7's malformed `38.91.107.[.]112` is not normalized by deleting the extra dot. The valid `38.91.107.112` row is independently sourced to eSentire.
- Rapid7 lists `67.220.7.79`; eSentire lists `67.220.72.79`. Both literal values are preserved separately with source context; neither is silently substituted. Coralogix's independent list also contains `67.220.72.79`, which supports eSentire's value, but `67.220.7.79` is retained because it is still printed by Rapid7.
- Generic proof-of-execution strings such as `NEMESIIS` and `RCE:` are not added as standalone markers; the more specific campaign markers already in the register cover them with fewer false positives.
- Symantec prints `38.33.37.165:30858` once, but lists `38.33.137.165:30858` elsewhere in the same article. The variant is treated as a probable misprint and excluded rather than added as a separate address.
- Elastic places `sspicli.dll` "into C:\Users\Public\Music" without giving the combined path, and `sspicli.dll` is a standard Windows DLL name. Neither a path nor a filename row is added; the context is kept on the payload-host IP.
- Reported CIDR ranges (for example a shared /16 or /24) are context only and are not converted into indicators.
- CVE-2026-105519 and IIS2Bleed are separate vulnerabilities. Their checks are labelled `CVE105519-*` and `IIS2BLEED-*`, and no indicators specific to them are imported into the register.
- The Huntress CSV includes `watchtowr[.]com` without a role explaining its inclusion. It is **excluded** from detection indicators, not labeled malicious.
- Truncated/path-pattern rows such as Huntress's `C:\Windows\TEMP\o_[6` are not treated as exact file paths. Documented patterns are implemented separately.
- Bitdefender's `38.33.129.162` and `38.33.135.99` infrastructure was observed on SQL Servers **without IIS**. It is excluded from this NemesIIS-focused register.
- Selected literal hashes and other values attributed to the two upstream CSVs were checked against their published text after `[.]` and `hxxp` refanging. No payloads were retrieved.
- Not every source URL/path is imported, and file hashes do not cover every compiled exploit assembly. This is a selected dataset, not a complete mirror of either vendor's feed.

## Source review

Supplied source URLs are recorded in [sources.json](./indicators/sources.json), including retrieval limitations. N-able returned HTTP 403. MSRC returned only its JavaScript shell; Microsoft's readable .NET update notes independently confirmed the CVE and update matrix.

Additional reporting located using domains represented in the reference template:

- [eSentire](https://www.esentire.com/security-advisories/nemesiis-exploited-following-disclosure-cve-2026-142748): additional addresses, scanner context, output names and command timelines.
- [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/nemesiis-iis2bleed-detection): NemesIIS request-layer normalization and in-process blind spots.
- watchTowr and GreyNoise pages linked by the supplied reports were attempted but returned HTTP 403; no indicators are attributed to unread content.
- [Microsoft Security Research](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/): ARTEX observation, endpoint correlation and separate CVE-2026-105519 request guidance.
- [ACSC](https://www.cyber.gov.au/alert/further-critical-vulnerabilities-in-microsoft-web-applications): its three-CVE advisory and precautionary key-rotation recommendation; direct page retrieval timed out, so no IoCs were extracted.
- [Divert Counter-Recon](https://divert.cloud/blog/counter-recon-to-nemesiis-ransomware-keys): original report read; three explicitly described file hashes imported, while unmapped network values and sensitive recovery/controller material were excluded. Claims remain single-source.

This review did not establish new primary NemesIIS IoCs from every domain in the template. Search-result summaries were used for discovery only, not as sole evidence for indicator rows.

To update: read the primary report, validate literal value/type, distinguish observed from blocked/attempted delivery, retain shared-service/scanner cautions, add a resolvable source ID, run the tests and record the review in the changelog.

A second review on 2026-12-10 checked an external summary report and its listed sources. It added Previdian, RedEye and Coralogix indicators and Corelight/Coralogix behaviors. Cycode returned HTTP 403, and the CSA and Cal OES PDFs were not text-extractable, so no indicators are attributed to them.

A third review on 2026-12-11 followed up four further summary reports. Check Point (empty response), SentinelOne (HTTP 429) and CERT-EU (connection failed) could not be read. Bitdefender, WaterISAC and CyberXTron contained no new values. SANS ISC was not reviewed because the cited diary URL was invalid.
