# Changelog

Section headings match the Git release tags.

## 1.3 - 2026-12-12

- Import Talos' NemesIIS IOC list and new Huntress IoC rows; detect `NemesIISEND` markers and machineKey extraction through .NET reflection.
- Add clearly separated IIS2Bleed (CVE-2026-145705) checks: short-name 404 to 206 correlation in IIS logs (Win32 998 is `High`), bugcheck 0x3B/0x12E in the System log, and HTTP.sys HTTP/2 and HTTP/3 settings in the inventory.
- Record which web roots' `web.config` files set an explicit machineKey, without reading key values. Both NemesIIS and IIS2Bleed can expose such keys.
- Add a Sentinel KQL query for the IIS2Bleed correlation.
- Add clearly separated CVE-2026-105519 checks from Equixly's patch-diff analysis: a refused path followed by an anonymous 200 on a variant (`CVE105519-AUTHZ-BYPASS`), cookieless tokens in paths (`CVE105519-COOKIELESS-TOKEN`), and a Forms authentication inventory. Add a Sentinel KQL query for them.
- Register Equixly's CVE-2026-105519 analysis and Microsoft's out-of-band guidance as sources, and record the vendor review that found no new IoCs for CVE-2026-145705 or CVE-2026-105519.
- Register the researchers' write-up, Equixly and Elastic's rule as sources; CERT-EU is now read.
- Register 762 indicators in total. Document curation and exclusions in `IOCS.md` and `sources.json`.

## 1.2 - 2026-12-11

- Read Sysmon event 7 for `w3wp.exe` only, using an XPath query filter. Report modules loaded from user-writable staging directories, and state in `.compiled` findings whether the linked `App_Web_*` assembly was loaded.
- Add a `sha1` indicator type. `-HashFiles` now also computes SHA-1 when the register contains SHA-1 values, using prebuilt lookup tables.
- Replace per-indicator regex matching with one compiled regex per indicator type, so text matching stays fast with hundreds of indicators.
- Import a curated copy of Sophos' NemesIIS IoC list and SecurityHQ's additional exploit source; add `NEMESIISEND9F3A`, `nem_<8 hex>.txt` and `nms<digits>.txt` output pivots and reflective-loader request markers.
- Add SOCRadar's staging-server indicators (9 IPv4, 11 SHA-256, host artifacts and the `X-NemesIIS` header marker).
- Detect `.q7x` pages, hidden pages in web roots, `web.config` files that register non-standard extensions as ASP.NET pages, and webshell requests with `p=` plus `c=whoami`/`c=host`/`c=mk`. The Sentinel IIS query also covers the webshell requests.
- Register 729 indicators in total. Document curation and exclusions in `IOCS.md` and `sources.json`.

- Added a content check for ASP.NET `.compiled` records in Temporary ASP.NET Files, ported from Elastic's VB directive-breakout YARA rule. Hits are `High` findings with the linked `App_Web_*` assembly and API annotations, and work without IIS logs.
- Added a local-account check for the `svc32` and `svc_iis<6 hex>` backdoor administrators reported by Acronis.
- Added process markers `__NEM_` (MyCERT), `__NO_WEBCONFIG__` (Elastic), `NEMESIISvbs` (Symantec), and `NEM_C2`/`nemesis_part_` (Acronis).
- Added 89 source-verified indicators from Elastic, Blackpoint, Acronis, Symantec and MyCERT: 45 IPv4, 10 domains, 24 SHA-256, plus file paths, a filename and markers.
- Recorded reviewed, unavailable and excluded sources and values in `sources.json` and `IOCS.md`.

## 1.11 / 1.12 - 2026-12-10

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
