# IIS2Bleed — CVE-2026-145705

HuntBeyond | 2026-12-10 | Research candidates, not tenant-tested.

HTTP.sys memory disclosure may expose application secrets; subsequent code execution is conditional. Windows updates were released December 8. No confirmed in-the-wild exploitation established by the sources reviewed. Do not confuse this flaw with NemesIIS.

## Query library
- [iis2bleed-exposure.kql](../DefenderXDR/iis2bleed-exposure.kql)
- [iis2bleed-worker-execution.kql](../DefenderXDR/iis2bleed-worker-execution.kql)
- [iis2bleed-webshell.kql](../DefenderXDR/iis2bleed-webshell.kql)
- [iis2bleed-outbound.kql](../DefenderXDR/iis2bleed-outbound.kql)
- [iis2bleed-http-correlation.kql](../Sentinel/iis2bleed-http-correlation.kql)
- [iis2bleed-bugcheck.kql](../Sentinel/iis2bleed-bugcheck.kql)
- [iis2bleed-http-correlation.spl](../Detection-Engineering/SPL/iis2bleed-http-correlation.spl)

## Hypotheses
| Hypothesis | Evidence | ATT&CK candidate |
|---|---|---|
| Historical exposure | Asset and patch inventory | Inventory |
| Attempted exploitation | Correlated short-name 404 and partial response with Win32 998 | T1190 |
| Possible driver instability | Bugcheck 0x3B and crash dump analysis | Not a technique by itself |
| Subsequent execution | IIS worker descendants | T1059 |
| Persistence | Unexpected server-side script writes | T1505.003 |
| Subsequent communications | Rare outbound destinations | T1071/T1105, context dependent |
| Exposed secret abuse | Unexpected database, service account or cloud identity authentication | T1078, if corroborated |

## Telemetry and investigation
Collect IIS W3C access logs with client/server IP, site, URI, HTTP and Win32 status, protocol and timestamp. Enable custom Range request-header logging at site level where approved; default logs omit it. Review anomalous multipart responses at TLS termination where available. Do not retain sensitive response bodies indiscriminately. Confirm parser field names and trusted proxy attribution. Sentinel query uses a symmetric 30-second window; SPL uses preceding events only. Both are starting points; tune for shared proxies and deduplicate matches. Normal range requests and short-name scanners can create noise. Crash events are nonspecific and require dump analysis.

Review historical exposure even after patching. Correlate requests with endpoint activity and application/identity logs; absence of child processes does not exclude disclosure. Check unusual authentication against accounts whose secrets were accessible to the application. Preserve evidence and coordinate containment, Windows patching, and rotation of potentially exposed machine keys and credentials. If patching must be delayed, consult vendor guidance on disabling HTTP/2 and HTTP/3; assess service disruption and reboot requirements. Short-name filtering alone does not remediate the underlying flaw.

## Detection deployment
Primary candidate: IIS2Bleed suspicious HTTP response correlation. Test against normal range traffic and synthetic log records; verify source attribution and event timestamps. No confirmed campaign IOCs included. No live query execution or production validation performed.

## References
- https://www.cert.europa.eu/publications/security-advisories/2026-024/
- https://www.elastic.co/security-labs/threat-command/nemesiis-iis2bleed-detection
- https://blog.talosintelligence.com/cve-2026-142748-nemesiis-exploitation/
- https://iis2bleed.com/
- https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705

Detection hypotheses informed by CERT-EU, Elastic and Talos; KQL/SPL implementations are independently authored research candidates.
