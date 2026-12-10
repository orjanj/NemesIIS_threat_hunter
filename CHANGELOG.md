# Changelog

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
