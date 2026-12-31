# SIEM hunting

These queries are defensive **starting points**, not production-certified detection rules. They have not been executed against a live tenant. Validate schema, ingestion, timestamps, case handling, field types and expected benign activity before scheduling alerts.

Default hunting window starts **2026-12-08 00:00:00 UTC**. Widen it according to exposure and retention; do not interpret this as a proven start of all exploitation. Keep HTTP errors in scope.

## Query files and expected schemas

| Query | Platform / prerequisites |
| --- | --- |
| [defender-process.kql](./defender-process.kql) | Defender XDR advanced hunting `DeviceProcessEvents`. Direct IIS children, the five reported completion markers in direct `w3wp.exe` children, argument-less `notepad.exe`, IIS PowerShell `.txt` downloads from `*.trycloudflare.com`, temp-path `svchost.exe`, and key-discovery pivots. No Sentinel watchlist dependency. |
| [defender-secondstage.kql](./defender-secondstage.kql) | Defender XDR `DeviceFileEvents`. IIS worker -> PowerShell -> `win.exe` creation under TEMP, plus numeric `nemesis_part_<NN>.txt` temporary artifacts. The former correlates to Field Effect's `160.119.71.127` delivery-attempt report; honeypot telemetry does not establish a successful download or execution. |
| [defender-webshell-filecreate.kql](./defender-webshell-filecreate.kql) | Defender XDR `DeviceFileEvents`; matches IIS-worker-created `_vti_<6hex>.aspx`, `fm_<hex>.aspx` and `Core_v<digits>.aspx` files under the default `inetpub\wwwroot`. Adjust for custom roots; deployments can match. |
| [defender-weaxor.kql](./defender-weaxor.kql) | Defender XDR `DeviceProcessEvents` + `DeviceNetworkEvents`; correlates `w3wp.exe` to argument-less `notepad.exe` with a connection to Sophos-observed `192.163.172.224` within 10 minutes. |
| [defender-alerts.kql](./defender-alerts.kql) | Defender XDR `AlertInfo`. Broad Microsoft IIS compromise/webshell alert titles; useful as correlation, not CVE-specific IoCs. |
| [defender-iis-crash.kql](./defender-iis-crash.kql) | Defender XDR `DeviceEvents`. IIS worker crash/fault/error leads; correlate with suspicious HTTP requests and Windows WAS 5011 events. |
| [defender-compile-correlation.kql](./defender-compile-correlation.kql) | Defender XDR `DeviceProcessEvents` + `DeviceImageLoadEvents`; correlates `vbc.exe`/`csc.exe` or `App_Web_default.aspx.*.dll` evidence with a subsequent suspicious child of the same `w3wp.exe` within one second. |
| [defender-exchange-ews.kql](./defender-exchange-ews.kql) | Defender XDR `DeviceProcessEvents`; hunts `w3wp.exe` from `MSExchangeServicesAppPool` launching `vbc.exe` in an Exchange EWS context. Legitimate ASP.NET compilation can match. |
| [defender-phoenix.kql](./defender-phoenix.kql) | Defender XDR `DeviceProcessEvents`, `DeviceFileEvents`, `DeviceImageLoadEvents` and `DeviceNetworkEvents`; independent PHOENIX worker, startup-file, ASP.NET-cache DLL-load and network leads. Correlate process lineage and validate application/DLL provenance. |
| [defender-worm-egress.kql](./defender-worm-egress.kql) | Defender XDR `DeviceNetworkEvents`; hunts IIS worker/direct-child SMB/RDP/WinRM connections and IPdeny connections followed by outbound TCP 80/443 fan-out. IPdeny DNS-only lookups are not covered; `RemoteUrl` must be populated. Results are triage leads without a fixed threshold; IPdeny and authorized scanning can match. |
| [sentinel-iis.kql](./sentinel-iis.kql) | Sentinel `W3CIISLog`, with `csUriStem`, `csUriQuery`, `cIP`, `scStatus`, `csUserAgent`. Adjust for custom IIS/WAF tables. Also flags cookieless-session rewrite shapes, `/ClientWebServic/` and `.aspz` scan pivots, `nemesiis/2.0` variants, generic CVE-2026-142748 User-Agent forms, `NemesIIS-Audit/1.0`, `autohunt/1.0` with `x.trustx.cc` or `/iispost.php`, Unicode delimiters including U+2000–U+200A/U+2029/U+0085, the NCSC `/(X(XA))/` + WinSxS/`aspnet_webadmin` + traversal conjunction, hexadecimal `X-NemesIIS`, `X-Marker: PWNED-...`, `X-Nemesis: ok` response-header correlation, `143.244.55.0/24` `/owa/` scans, multipart `Range` values, and custom reported headers. Optional custom-header mappings and response-header logging are required. HTTPERR logs are not in `W3CIISLog`; ingest them separately if available. |
| [sentinel-iis2bleed.kql](./sentinel-iis2bleed.kql) | Sentinel `W3CIISLog` with `scWin32Status` and `sIP`. **IIS2Bleed (CVE-2026-145705)**, a separate vulnerability: correlates a short-name 404 with a 206 from the same client within 30 seconds. Ported from Elastic's rule. |
| [sentinel-cve-2026-105519.kql](./sentinel-cve-2026-105519.kql) | Sentinel `W3CIISLog` with `csUserName` and `sIP`. **CVE-2026-105519**, a separate vulnerability: a refused path followed by an anonymous 200 on a variant of it within 15 minutes, cookieless tokens and reported request-shape leads. Path variants are approximated in KQL; requires `cs-username` logging. |
| [sentinel-windows-events.kql](./sentinel-windows-events.kql) | Sentinel `WindowsEvent`, `Provider`, `EventID`, dynamic `EventData`. Security 4688/4663/4698/4699/4702/4720/4732, TaskScheduler 106, Sysmon 1/7/11 or Defender 1116/1117/5007 ingested. Includes the five completion markers in direct IIS-worker children, IIS PowerShell/Cloudflare `.txt` downloads, `UpdateIntegrity` + `datacheck.js`, Autohunt/ARTEX/Edge task names, `KH-END` with IIS-to-cmd lineage, exact `o_<6 chars>.txt` TEMP creation by `w3wp.exe`, IIS-created named ASPX files under the default web root, `echo artex-<digits>`, reported Defender loader/worm names, other IIS-created TEMP and `nms<hex>.txt` artifacts, ASP.NET-cache DLL loads, argument-less Notepad, `nmsadm`, webshell patterns and PHOENIX leads. Event 4732 may contain a SID or unresolved member name; correlate it with account creation. **Not** the `SecurityEvent` table schema. |
| [sentinel-network-iocs.kql](./sentinel-network-iocs.kql) | Sentinel `DeviceNetworkEvents` connector and watchlist named `NemesIIS_IOCs`. Adds the combined `38.33.137.165:21053` `/Swagger/` C2 correlation. No external feed download at query time. |
| [sentinel-sysmon-network.kql](./sentinel-sysmon-network.kql) | Sentinel `WindowsEvent` with Sysmon 22 `QueryName` and Sysmon 3 `DestinationIp`, `DestinationPort`, `Protocol` and `Initiated`. Exact reported worker hostname, outbound TCP/80 Sorry destination, and `38.33.137.165:21053` Cobalt Strike C2; correlate the latter with `/Swagger/` in proxy/HTTP telemetry. Verify populated fields against raw events; a DNS query alone is not a successful connection. |
| [sentinel-proxy-tls-template.kql](./sentinel-proxy-tls-template.kql) | **Template only:** replace the table and map fields for outbound HTTP host, TLS SNI, method and explicitly retained `X-Nemesis-Token` header. Exact hostname/SNI and independent POST-with-header leads; TLS inspection is required for HTTPS headers, and encrypted or unavailable SNI creates a coverage gap. No header value is projected. |
| [sentinel-chisel-network.kql](./sentinel-chisel-network.kql) | Sentinel `DeviceNetworkEvents`. Inferred Chisel-to-private LDAP/Kerberos/Global Catalog/SMB port hunt; validate private-IP semantics and authorized tunneling. |
| [splunk-process.spl](./splunk-process.spl) | Windows XML Security/Sysmon ingestion with extracted fields. Includes completion markers only when the process parent is `w3wp.exe`. Replace `YOUR_WINDOWS_INDEX` and sourcetypes; confirm your add-on's command/parent field names. Search-time timezone affects its absolute earliest value. |
| [elastic-iis.esql](./elastic-iis.esql) | Elasticsearch **9.2+** (`URL_DECODE`) or compatible Serverless; Elastic IIS access integration, ECS `url.original`, `user_agent.original`, `source.ip`, `host.name`, HTTP fields. |

Queries are deliberately not advertised as equivalent across products. The Elastic query remains a narrower IIS-log hunt and omits the PowerShell/KQL Unicode-delimiter-only branch; its Unicode quote/separator conjunction includes the expanded published separator set. No query establishes that a payload executed. Missing fields or truncated paths can hide activity.

The Sentinel Windows-event query also correlates Security 4698/4702 task names `WinDefendUpdate` with the reported `C:\Windows\Temp\heal.bat` action and `MyTaska` with `C:\Windows\Temp\conhoz.exe`. Require task content ingestion, inspect legitimate deployment and do not treat a name match as proof. Previdian's worm was also attempted through PHP vulnerabilities; its artifacts alone do not identify the initial access vector.

For Security 4663 the query preserves the broad WinSxS `default.aspx` access lead, and labels the narrower `aspnet_webadmin` + raw `AccessList` `%%4416` ReadData match in `HuntContext`. It does not compare the mask to exactly `0x1`, so combined rights can match. Both require prior success Audit File System and appropriate SACLs; the narrower lead specifically requires a ReadData success SACL on the relevant files. Validate the ingested field format: a translated or missing `AccessList` will not match the narrow lead. Authorized legacy administrative testing can match; access alone does not prove execution.

External Huntress-authored [experimental Sigma rules](https://gist.github.com/4ndr3w6/f145c029cba3dadc64c6caeb9c4357f1) include carrier read, code-generation write and ordered correlation. The write rule also requires WriteData/AppendData success SACLs on code-generation roots. [YARA rules](https://gist.github.com/4ndr3w6/d9fbb54f63a38c32ba7817ac47c531b8) cover generated VB source and a PoC-specific compiled assembly, potentially without child-process evidence. Neither package is executed by this project or independently tested here; validate before use. Their carrier rule is medium severity, whereas the local collector's High severity is a triage choice. The Huntress article itself returned HTTP 403.

The Elastic query returns at most 1,000 rows. It includes U+FF02 in the supplied Unicode path correlations, but does not inspect arbitrary response headers. Increase its limit within cluster constraints or partition the time window and export all results. Configure equivalent result limits and pagination in other SIEMs; UI truncation is not evidence that no other matches exist.

## Import indicators once, retain metadata

Use [../indicators/iocs.csv](../indicators/iocs.csv); resolve provenance through [../indicators/sources.json](../indicators/sources.json).

### Sentinel watchlist

Create `NemesIIS_IOCs` with CSV header row and search key **value**. Preserve all six columns. The network query separates IPv4 from exact host matches, brings role/confidence/source into each result and does not treat scanner hits as malicious by default. It also emits a lower-confidence correlation for Python/PythonW connections to the four public Ethereum RPC services reported by N-able; those shared services are not in the watchlist and must not be blocked generally. `ipv4_cidr` rows are intended for explicit range-aware queries such as the Sentinel IIS `/owa/` correlation; the exact-value network watchlist lookup intentionally does not broaden them to every endpoint connection. `ja4` rows require a source table that retains an exact JA4 field; they are not available in standard IIS W3C or Defender `DeviceNetworkEvents` schemas.

For file hashes in Sentinel with Defender tables:

```kusto
let Hashes = _GetWatchlist("NemesIIS_IOCs")
    | where type == "sha256"
    | project IocSHA256 = tolower(tostring(value)), confidence, source_id, context;
DeviceFileEvents
| where Timestamp >= datetime(2026-12-08T00:00:00Z)
| extend IocSHA256 = tolower(SHA256)
| where isnotempty(IocSHA256)
| lookup kind=inner Hashes on IocSHA256
| project Timestamp, DeviceName, FolderPath, FileName, IocSHA256,
    InitiatingProcessFileName, confidence, source_id, context
```

Not all Defender events populate SHA-256. A missing value is a telemetry gap, not a negative hash result; collect the file hash through approved tooling.

### Splunk lookup

Upload the CSV as lookup file `nemesiis_iocs.csv`. For normalized firewall/proxy data, replace the example index and IP field:

Set `lookup_type` **before** the lookup:

```spl
index=YOUR_NETWORK_INDEX earliest="12/08/2026:00:00:00" latest=now
| eval lookup_type="ipv4"
| lookup nemesiis_iocs.csv type AS lookup_type value AS dest_ip
    OUTPUT role confidence source_id context
| where isnotnull(source_id)
| table _time src_ip dest_ip dest_port role confidence source_id context
```

Use `src_ip` instead of `dest_ip` to pivot on inbound exploit-source addresses. An outbound C2 lookup against an inbound client field changes the meaning of the result. For domain lookups normalize the **parsed hostname** to lowercase and strip only a trailing dot, then use `type="domain"`. Do not substring-match an IP, scan an entire URL for an exact-domain comparison, or block an entire hosting provider.

### Other SIEMs

Map IP values to the correct source/destination fields, domains to parsed DNS/HTTP hosts, URLs to complete normalized URLs, SHA-256 to whole-file SHA-256, and file/path/task/marker values to appropriate endpoint telemetry.

For `nemesis-relay.infraestrutura-dab.workers.dev`, compare the complete DNS query, parsed proxy hostname or TLS SNI case-insensitively after removing a terminal DNS dot; do not broaden the match to `workers.dev`. Outbound POST with `X-Nemesis-Token` is a separate correlation and requires retained HTTP headers. The local W3C parser and IIS query only search the custom fields actually supplied to them: inbound IIS logs on the affected server are not outbound proxy telemetry. Raw logs and exported evidence can contain sensitive header values; control access and retention. Authorized security analysis, sandboxes and vulnerability scans can match these leads.

`url` rows are literal URLs, except the explicitly labeled `staging-prefix` row. Do not compare full URL rows with only URI-path fields. Scheme, port, path case and query-string representation matter; document any normalization and avoid silently broadening matches.

## Correlation and triage

1. In IIS/WAF telemetry find abnormal paths with multi-dot traversal, Unicode delimiter/line separator combinations, VB code fragments or WinSxS target paths. Retain the original path and full status/substatus.
2. Correlate by server and time with worker-process execution. Use process GUIDs/unique IDs and creation timestamps, not PID alone. Follow **descendants**, not only the direct-parent query.
3. Investigate `vbc.exe` or `csc.exe` as compiler leads, not standalone exploit verdicts. Normal compilation can match; prioritize same-worker temporal correlation and unexpected ancestry.
4. Hunt for key and database-secret searches, `AutoGenKeys`, credential/metadata access, temp payloads, changed web files, new tasks/Run values and unusual outbound traffic. The Chisel rule is an inferred behavior pivot and needs local validation.
5. Examine 4663 file-access events only if the required auditing/SACL existed. Inspect `AccessList` for `%%4416` and retain `AccessMask` for context; an event is not proof of successful compilation or execution.
6. Account for wholly in-process exploitation and missing command-line/script-block logging. Also examine EDR memory/module telemetry and application-specific evidence.

Correlate with authorized vulnerability testing and legitimate deployments. Signed Zoom executables, dual-use tools, mining pools, scanners and filenames must not be automatically labeled malware. Use the register's confidence/context in alert routing and triage.

Behavior sources: Huntress, Rapid7, Field Effect, CrowdStrike, Unit 42, eSentire and Elastic; exact URLs and access status are in [sources.json](../indicators/sources.json). These locally written queries are not copies or claimed equivalents of vendor-managed detections.
