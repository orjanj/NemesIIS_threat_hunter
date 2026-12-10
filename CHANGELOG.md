# Changelog

## 1.2.0 - 2026-12-10

- Added 15 exploit-source IPv4 indicators: 10 from Previdian's primary honeypot report, 4 Defused Cyber addresses available only via RedEye (weaker provenance, documented), and 1 from Coralogix/Snowbit.
- Added a `user_agent` indicator type with Previdian's exploit-client User-Agents, and the `X-Marker`/`hackedhacked` proof-of-execution markers.
- Parse HTTP.sys HTTPERR logs by default (`cs-uri` field), since many rejected attempts only appear there.
- Added the `IIS-REQUEST-COOKIELESS` rule for Corelight's cookieless-session rewrite shape.
- Read Application event 1309 for the ASP.NET *leading ..* traversal error, which occurs after injected code has already run.
- Scan both .NET 4 Temporary ASP.NET Files directories by default and flag recent `App_Web_*.dll`/`.vb` compilation artifacts.
- Preserve unnamed, positional event data (needed for ASP.NET events).
- Sentinel and Elastic IIS queries now include exploit-client User-Agents; Sentinel also flags cookieless shapes.
- Recorded additional reviewed and unavailable sources in `sources.json`.

## 1.1.0 - 2026-12-10

Security hardening after a code review. No backdoor, network access or execution of collected data was found.

- Validate every directory before access. UNC, device, relative and unexpanded paths, non-fixed drives and link/junction components are reported as gaps. This prevents planted IIS log/web-root configuration from causing SMB credential leakage.
- Refuse to import the module or write reports when untrusted principals can modify the tool, its parent directories or the report parent directory.
- Store default reports below the tool's own `reports` directory and apply an explicit Administrators/SYSTEM/current-user ACL to each report directory.
- Neutralize spreadsheet formula prefixes in `findings.csv` and `coverage.csv`; `report.json` keeps original values.
- Parse event XML with DTD processing prohibited, cap per-finding evidence at 8,192 characters, and check reported file paths without following links.
- Pin the CI checkout action to a commit SHA, and add tests for path, ACL, CSV and DTD handling.

## 1.0.0 - 2026-12-10

- Added a standalone Windows PowerShell live hunter for CVE-2026-142748.
- Added explicit findings, coverage gaps, per-section error isolation and JSON/CSV reports.
- Added local process/network, event-log, W3C request, file/hash and persistence checks.
- Added source-attributed IoCs with scanner, correlation, reported-malicious and legitimate-binary distinctions.
- Reviewed supplied sources and additional eSentire/Elastic reporting; recorded unavailable sources without inventing evidence.
- Added Defender XDR, Sentinel, Splunk and Elastic SIEM hunting queries and integration guidance.
- Added dependency-free synthetic regression tests; Windows live execution and SIEM tenant validation remain outstanding.
