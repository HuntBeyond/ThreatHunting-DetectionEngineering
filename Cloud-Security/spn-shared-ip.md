# Multiple service principals signing in from the same IP

## Hunting hypothesis

An unexpected source IP authenticating successfully as several distinct Microsoft Entra service principals within a short period may indicate shared or compromised workload credentials, or common infrastructure used for unauthorized access. The pattern is an investigation lead, not proof of compromise.

## Detection logic

Run [entra-multiple-service-principals-same-ip.kql](../DefenderXDR/entra-multiple-service-principals-same-ip.kql) in Microsoft Defender XDR Advanced Hunting.

- Source table: `EntraIdSpnSignInEvents`. Microsoft documents an Entra ID P2 prerequisite.
- Default lookback: 7 days.
- Default window: fixed one-hour UTC buckets.
- Default threshold: at least three distinct `ServicePrincipalId` values from the same IP and tenant.
- Successful sign-ins only (`ErrorCode == 0`); managed identity sign-ins are excluded by default.
- Results include first/last observed times, event counts, distinct principals, names, application IDs, resources, resource tenants, user agents and countries. Distinct resource names and application IDs are context; neither substitutes for distinct service principal object IDs.

The threshold is a starting point for hunting, not a universal indicator of maliciousness. Increase it or tune by workload type as needed.

## Investigate a flagged source

Use this source-specific pivot to examine the underlying sign-in events. Replace the documentation-only address with the IP being investigated in your own tenant.

```kusto
let TargetIP = "192.0.2.1";
EntraIdSpnSignInEvents
| where Timestamp > ago(7d)
| where IPAddress == TargetIP
| project Timestamp, TenantId, IPAddress, ErrorCode,
    ServicePrincipalName, ServicePrincipalId, Application, ApplicationId,
    IsManagedIdentity, ResourceDisplayName, ResourceId, ResourceTenantId,
    Country, City, UserAgent, IsConfidentialClient, CorrelationId, ReportId
| order by Timestamp asc
```

1. Confirm which distinct service principal objects authenticated and which resources were targeted. A successful sign-in alone does not demonstrate that data was accessed or changed.
2. Review historical sign-ins for each principal: habitual source IP ranges, geolocation, user agents, target resources, workloads and sign-in outcomes.
3. Check authorized application owners, expected hosting/egress infrastructure, credential changes, permissions and consent. Use Entra audit logs and application/service principal inventory.
4. Review relevant workload identity risk detections and linked Defender alerts, then correlate with target-resource audit logs to establish what actions actually occurred.
5. Where credential compromise is supported by evidence, coordinate with identity and application owners under the authorized incident-response process. Preserve evidence and validate dependencies before rotating or revoking credentials.

## False positives and limitations

- Shared NAT or proxy egress, enterprise workload platforms, CI/CD runners, service providers, integration services and legitimate SaaS infrastructure can produce the same pattern.
- Fixed time buckets can split activity across adjacent hours. Increase the window or perform a focused per-IP timeline review where necessary.
- The query intentionally excludes managed identities; remove that filter for a separate, properly baselined hunt that includes them. Investigate failed attempts separately.
- `dcount()` is an approximate distinct count at high cardinalities; displayed lists are capped, so use the raw-event pivot for the full evidence.
- A common source IP does not necessarily mean a common operator. A sign-in event does not establish that a token was misused.
- The published KQL is a sanitized reconstruction inspired by investigation workflows. No customer data, real investigation IPs, alert IDs, or claims of production validation are included. A synthetic offline grouping check confirmed the expected distinct-ID threshold behavior; live tenant execution is still required.

## ATT&CK

[T1078.004 — Valid Accounts: Cloud Accounts](https://attack.mitre.org/techniques/T1078/004/) may apply if the investigation establishes unauthorized use of cloud identity credentials. The shared-IP pattern alone is not sufficient for an ATT&CK attribution.

## References

- [Microsoft Defender XDR — EntraIdSpnSignInEvents](https://learn.microsoft.com/defender-xdr/advanced-hunting-entraidspnsigninevents-table)
- [Microsoft Entra — Service principal sign-in logs](https://learn.microsoft.com/en-gb/entra/identity/monitoring-health/concept-service-principal-sign-ins)
- [Microsoft Entra — Workload identity risk detections](https://learn.microsoft.com/en-us/azure/active-directory/identity-protection/concept-workload-identity-risk)
- [Kusto — dcount aggregation](https://learn.microsoft.com/en-us/kusto/query/dcount-aggregation-function)
