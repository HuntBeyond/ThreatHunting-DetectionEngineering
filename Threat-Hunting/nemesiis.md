# NemesIIS | IIS exploitation hunting

**Author:** HuntBeyond | **Status:** Research draft, 2026-12-10. No live tenant validation. The reported CVE-2026-142748 association, exploitation details and indicators have not been independently verified; treat as hypotheses, not confirmed intelligence.

## Objective
Identify possible abuse of ASP.NET compilation and subsequent IIS compromise, including systems patched after exposure. Normal compiler execution is not proof of exploitation.

## Query library

- [vulnerability](../DefenderXDR/nemesiis-vulnerability.kql)
- [compiler](../DefenderXDR/nemesiis-compiler.kql)
- [compiler-correlation](../DefenderXDR/nemesiis-compiler-correlation.kql)
- [recon](../DefenderXDR/nemesiis-recon.kql)
- [webshell](../DefenderXDR/nemesiis-webshell.kql)
- [machine-key](../DefenderXDR/nemesiis-machine-key.kql)
- [network](../DefenderXDR/nemesiis-network.kql)
- [reported-iocs](../DefenderXDR/nemesiis-reported-iocs.kql)
- [WAF exploitation patterns (Splunk)](../Detection-Engineering/SPL/nemesiis-waf.spl)

## Hypotheses and evidence

| Hypothesis | Evidence | ATT&CK candidate |
|---|---|---|
| Exploitation attempt | Suspicious decoded URI, WAF disposition, IIS request logs | T1190 |
| Execution | Compiler and suspicious commands sharing worker PID and creation time | T1059, T1127 (context dependent) |
| Discovery | IIS-associated account, system and network reconnaissance | T1033, T1082, T1016, T1057 |
| Persistence | Unexpected server-side executable file, hash and deployment history | T1505.003 |
| Configuration access | Suspicious references to machine keys or configuration files | Investigate credential access; not proof of theft |
| Network activity | Rare outbound connections, download evidence | T1071, T1105 (context dependent) |

## Investigation workflow
1. Inventory IIS servers and historical exposure using patch records and asset inventory. Do not restrict behavioral hunts to current vulnerability inventory.
2. Search 30 days where retained; preserve raw and normalized WAF/IIS requests, UTC timestamps, request IDs, status and proxy routing. A successful HTTP response alone is not proof of execution.
3. Correlate requests with endpoint process trees and worker creation times. Start with five minutes and tune for clock skew, asynchronous processing and normal compilation.
4. Review command lines, hashes, file paths, application pools, deployment history and outbound destinations. Preserve evidence before containment where feasible.
5. Escalate corroborated compromise, contain affected hosts, investigate persistence and lateral movement, and coordinate patching, credential/key rotation and recovery with application owners.

## Detection engineering
Primary candidate: **HuntBeyond – IIS compiler execution followed by suspicious post-exploitation activity**. Use compiler-correlation query as a starting point. Keep Timestamp, DeviceId and ReportId from the suspicious process event. Deduplicate matches and adjust lookback to scheduling cadence before deployment. Baseline approved application compilation, deployment scripts, monitoring agents and external APIs. Measure alert volume and confirmed positives; test with benign synthetic events and known-good workloads. No claim of production readiness.

## References and limitations
- [Searchlight Cyber research link supplied in discussion](https://lnkd.in/d-eGtV4Z)
- [Huntress research link supplied in discussion](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet)
- [Microsoft Security Update Guide](https://msrc.microsoft.com/update-guide)
- [MITRE ATT&CK](https://attack.mitre.org/)

Specific article URLs and reported IPs are unverified; validate before citing as authoritative or using for blocking. Endpoint network events may not retain original client IPs behind proxies. Direct in-process configuration access may not be visible in process telemetry. No employer or customer case data included.
