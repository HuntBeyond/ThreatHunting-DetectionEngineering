# ClickFix and numeric IPv4 hunting

Hypothesis: user-assisted execution can lead to unusual shell activity and outbound connections using noncanonical IPv4 representations.

Telemetry: endpoint process creation, network events, file creation and registry events. Confirm sensor coverage first.

1. Review numeric URL candidates in shell and downloader command lines using the KQL rule.
2. Normalize candidate hosts offline; distinguish valid IPv4 from arbitrary numbers.
3. Correlate process identity, device, time, network outcome and downloaded file hashes.
4. Review parent process and user context; distinguish browser prompts from confirmed execution.
5. Preserve evidence and contain confirmed malicious activity under the approved response process.

False positives: software testing, internal automation, numeric identifiers and legitimate encoded URLs. A match alone does not establish compromise.

ATT&CK: T1204 (User Execution), T1059.001 (PowerShell), T1105 (Ingress Tool Transfer) when supported by evidence.

Synthetic example: 3221225985 normalizes to 192.0.2.1, a documentation-only address. No live payloads are supplied.
