# Hunting obfuscated IPv4 in LOLBin command lines

## Hypothesis

User-assisted execution, including ClickFix-style social engineering, may result in shells, script interpreters or download utilities accessing an IPv4 destination expressed as a single number rather than conventional dotted-decimal notation. Search for the representation and then validate the actual endpoint network event.

This is a sanitized, reusable research candidate. The published revision has not been executed against a live Defender tenant. No incident logs, customer identifiers, or live payload URLs are included.

## 1. Find numeric URL hosts

Run [numeric-ipv4.kql](../Detection-Engineering/KQL/numeric-ipv4.kql) in Microsoft Defender XDR Advanced Hunting. It uses `DeviceProcessEvents` and searches common Windows shells, script interpreters and transfer utilities for numeric HTTP(S) URL hosts. It extracts individual matches and classifies decimal, hexadecimal and octal representations. Decimal values are checked against the unsigned 32-bit range; the hexadecimal and octal regular-expression alternatives are also range-bounded.

Example representations of the documentation-only IPv4 address `192.0.2.1`:

| Representation | Host value |
|---|---|
| Dotted decimal (canonical) | `192.0.2.1` |
| Single decimal integer | `3221225985` |
| Single hexadecimal integer | `0xc0000201` |
| Single octal integer | `030000001001` |

Use the [offline IPv4 normalizer](../Python-Tools/ipv4.py) to convert hexadecimal and octal candidates before checking network evidence. The process hunt identifies a command-line candidate, not proof of a connection or execution of downloaded content.

## 2. Corroborate decimal IPv4 with successful network events

The following Defender Advanced Hunting query preserves the network-first approach: convert the observed remote IPv4 address to its decimal integer, locate that value in the initiating process command line, and confirm the same integer appears as an HTTP(S) host. Unlike a free-text numeric match, the URL-host comparison reduces unrelated numbers in arguments, paths and filenames.

```kusto
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where ActionType == "ConnectionSuccess"
| where InitiatingProcessFileName in~ (
    "curl.exe", "powershell.exe", "pwsh.exe", "mshta.exe",
    "wscript.exe", "cscript.exe", "certutil.exe", "bitsadmin.exe",
    "wget.exe", "rundll32.exe", "regsvr32.exe", "msiexec.exe"
)
| extend DecimalIP = parse_ipv4(RemoteIP)
| where isnotnull(DecimalIP)
| where InitiatingProcessCommandLine has tostring(DecimalIP)
| extend CandidateHosts = extract_all(@"(?i)https?://([1-9][0-9]{0,9}|0)(?::[0-9]{1,5})?(?:[/?#\s\x22\x27]|$)", InitiatingProcessCommandLine)
| mv-expand NumericHost = CandidateHosts to typeof(string)
| where tolong(NumericHost) == DecimalIP
| project Timestamp, DeviceId, DeviceName, ReportId, ActionType,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    InitiatingProcessId, InitiatingProcessCreationTime,
    NumericHost, DecimalIP, RemoteIP, RemotePort, RemoteUrl, RemoteIPType
| order by Timestamp desc
```

This network view intentionally covers decimal hosts only. For broader discovery, remove the extraction and equality filters after the `has` line; review the resulting numeric-token matches manually. For external-destination-focused triage, optionally filter `RemoteIPType == "Public"`. Avoid applying that filter by default if internal/private destination activity is relevant. To review failed or blocked attempts, examine the available `ActionType` values in your tenant and adjust the success filter.

## Investigation workflow

1. Confirm the URL candidate is a valid numeric IPv4 representation and normalize it.
2. Correlate device ID, process ID and process creation time with network events; do not rely on PID alone.
3. Review the destination, connection outcome, parent process, account and command context.
4. Pivot to `DeviceFileEvents` and related process executions to determine whether content was written and executed. Prefer observed hashes and telemetry over assumptions about the destination.
5. Where relevant, examine the Explorer/script-interpreter chain and user execution context for ClickFix-style activity.
6. Preserve evidence and follow the authorized incident-response process if malicious activity is confirmed.

## Tuning and limitations

- Baseline sanctioned download workflows, developer testing, monitoring and automation. Numeric hosts are unusual, not inherently malicious.
- The process regex covers single-integer HTTP(S) hosts with the listed formats; it does not cover every accepted IPv4 spelling, mixed/dotted octal or hex, arbitrarily padded values, URL encoding, non-HTTP schemes, dynamically generated strings or command-line truncation.
- A successful network event confirms a connection, not transfer of a malicious payload. Proxies, NAT, redirects, process attribution and missing telemetry may prevent a direct match. Failed connections and attempts with missing endpoint telemetry remain outside the success-only example.
- Lookback, process set and exclusions should be tuned for the tenant. Keep initial hunts broad; only promote a detection after validating known benign and suspicious examples.
- Offline pattern checks used synthetic documentation addresses and boundary values. Live Defender execution and production tuning are still required.

## ATT&CK mapping

- [T1027 – Obfuscated Files or Information](https://attack.mitre.org/techniques/T1027/): candidate when numeric representation is deliberately used to obscure a destination.
- [T1204 – User Execution](https://attack.mitre.org/techniques/T1204/): applies only when user-assisted execution is evidenced.
- [T1059.001 – PowerShell](https://attack.mitre.org/techniques/T1059/001/): applicable when PowerShell execution is observed.
- [T1105 – Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/): applies only where transfer is independently established.

## References

- [Microsoft Defender XDR – DeviceProcessEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [Microsoft Defender XDR – DeviceNetworkEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table)
- [Kusto – parse_ipv4()](https://learn.microsoft.com/azure/kusto/query/parse-ipv4function)
- [Kusto – extract_all()](https://learn.microsoft.com/en-us/kusto/query/extract-all-function)
