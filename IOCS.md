# NemesIIS indicator reference

Reviewed **2026-12-10**. Scope: **CVE-2026-142748**, classic ASP.NET on .NET Framework under IIS. This is a curated hunting dataset, not an exhaustive feed, attribution statement or permanent blocklist.

## Machine-readable register

[indicators/iocs.csv](./indicators/iocs.csv) is the single source of indicator values used by the script and intended for SIEM lookups. [indicators/sources.json](./indicators/sources.json) maps every `source_id` to a URL, review date and source-access status.

CSV columns:

| Column | Meaning |
| --- | --- |
| `type` | `ipv4`, `domain`, `url`, `sha256`, `filename`, `filepath`, `task`, `registry_value`, `marker` |
| `value` | Literal refanged value, not a regular expression |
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

The PowerShell text hunter uses case-insensitive literal matching with IP/domain/hash/name token boundaries and URL terminators. Only the explicitly labeled `staging-prefix` URL permits an arbitrary suffix. SIEM field comparisons should respect the source system's URL path case semantics.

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

## Request-layer behaviors

Sources: Huntress, eSentire, Elastic, Unit 42.

- Multi-dot path segments such as `/.../`, often with long padding.
- WinSxS ASP.NET WebAdmin `default.aspx` paths.
- URL-encoded U+201C/U+201D quotation marks (`%E2%80%9C`, `%E2%80%9D`), fullwidth U+FF02 (`%EF%BC%82`) and U+2028 line separator (`%E2%80%A8`).
- VB directive/initializer fragments such as `Shared Sub New`, `#Const`, `HttpContext.Current` or `WScript.Shell`, in an abnormal request path.
- Cookieless-session forms and repeated path guesses can corroborate an alert, but are not standalone rules in this helper.
- Campaign markers and retrieval of temporary output files may occur in request paths or process telemetry.

The PowerShell request predicate combines traversal/WinSxS with delimiter or VB-code evidence. A WinSxS target without those features is returned as a lower-specificity pivot. It decodes percent encoding twice, case-insensitively matches predicates, and does not apply status-code or latency thresholds. It is not a full implementation of a vendor WAF or Elastic detection rule.

Log truncation, alternate encodings, different target files and payload variants can evade this predicate. Raw log lines are retained in findings; normalized text is used only for matching.

## Endpoint behaviors and prerequisites

Sources: Huntress, Rapid7, CrowdStrike, Field Effect, eSentire.

| Pivot | Caveat |
| --- | --- |
| `w3wp.exe` starts `vbc.exe`, often in pairs in Huntress telemetry | Normal ASP.NET compilation can do this. Pair counting is not implemented. Correlate request and process timelines. |
| IIS worker starts `cmd.exe`, PowerShell/SQL PowerShell, discovery tools or `certutil.exe` | Some applications legitimately spawn tools. Direct-parent checks miss shell grandchildren and in-process payloads. |
| `findstr` searches for `machineKey`; registry queries target `AutoGenKeys` | Investigate especially beneath IIS ancestry. Administrative investigations can match. The tool does not read key material. |
| `C:\Windows\Temp\svchost.exe --bypass` or `--nosb` | Distinguish from the real Windows service host and other legitimate locations. |
| `w3wp.exe` accesses WinSxS `default.aspx` in Security 4663 | Requires file-system auditing and a pre-existing SACL for the desired access. File access is not proof of execution. |
| PowerShell script blocks reference payload infrastructure or key discovery | 4104 must already have been enabled; logging is not retroactive and blocks may be fragmented. |
| New web pages/handlers/configuration in actual web roots | Check all applications and virtual directories, not only the default site. Legitimate deployments produce false positives; timestamps may be forged. |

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
- **No separate IIS2Bleed indicators.** Some sources discuss both vulnerabilities, but this register does not merge them.
- **No guessed repairs:** Rapid7's malformed `38.91.107.[.]112` is not normalized by deleting the extra dot. The valid `38.91.107.112` row is independently sourced to eSentire.
- Rapid7 lists `67.220.7.79`; eSentire lists `67.220.72.79`. Both literal values are preserved separately with source context; neither is silently substituted.
- The Huntress CSV includes `watchtowr[.]com` without a role explaining its inclusion. It is **excluded** from detection indicators, not labeled malicious.
- Truncated/path-pattern rows such as Huntress's `C:\Windows\TEMP\o_[6` are not treated as exact file paths. Documented patterns are implemented separately.
- Bitdefender's `38.33.129.162` and `38.33.135.99` infrastructure was observed on SQL Servers **without IIS**. It is excluded from this NemesIIS-focused register.
- Selected literal hashes and other values attributed to the two upstream CSVs were checked against their published text after `[.]` and `hxxp` refanging. No payloads were retrieved.
- Not every source URL/path is imported, and file hashes do not cover every compiled exploit assembly. This is a selected dataset, not a complete mirror of either vendor's feed.

## Source review

All ten supplied source URLs are recorded in [sources.json](./indicators/sources.json), including retrieval limitations. N-able returned HTTP 403. MSRC returned only its JavaScript shell; Microsoft's readable .NET update notes independently confirmed the CVE and update matrix.

Additional reporting located using domains represented in the reference template:

- [eSentire](https://www.esentire.com/security-advisories/nemesiis-exploited-following-disclosure-cve-2026-142748): additional addresses, scanner context, output names and command timelines.
- [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/nemesiis-iis2bleed-detection): NemesIIS request-layer normalization and in-process blind spots.
- watchTowr and GreyNoise pages linked by the supplied reports were attempted but returned HTTP 403; no indicators are attributed to unread content.

This review did not establish new primary NemesIIS IoCs from every domain in the template. Search-result summaries were used for discovery only, not as sole evidence for indicator rows.

To update: read the primary report, validate literal value/type, distinguish observed from blocked/attempted delivery, retain shared-service/scanner cautions, add a resolvable source ID, run the tests and record the review in the changelog.
