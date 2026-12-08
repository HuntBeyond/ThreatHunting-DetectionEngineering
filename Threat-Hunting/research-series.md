# HuntBeyond research series

Independent, sanitized research hypotheses inspired by prior defensive investigations. No real incident outcomes or employer telemetry are asserted.

| Theme | Hypothesis and evidence |
|---|---|
| ClickFix | User-assisted shell execution precedes a download. Correlate RunMRU, process ancestry, network and file events; distinguish execution from a prompt. |
| SharePoint | Unexpected IIS child processes or ASPX writes may indicate exploitation. Correlate patch inventory, WAF/IIS logs, file hashes and endpoint activity. |
| Supply chain | An unexpected software or extension update precedes anomalous child processes or connections. Compare publisher, version, package provenance and deployment records. |
| Cloud identity | Privilege or credential changes precede unusual resource access. Correlate audit actor, target, approval, sign-in and resource logs. |
| Linux | Unexpected SSH forwarding or key changes may indicate unauthorized access. Review authentication logs, process ancestry and approved administration. |
| AI-assisted adversaries | Automated discovery and credential abuse may manifest as unusual request volume and sequences. Baseline identity types separately; correlate audit events. Do not infer AI usage from velocity alone. |
| Credential theft | Unusual browser database activity and script loading merit review. Confirm access using available forensic artifacts; file modification alone is insufficient. |

## Investigation workflow
Establish scope and sensor coverage; collect original evidence; correlate independent signals; document alternative explanations; coordinate containment; record gaps and detection improvements.

## References
- [MITRE ATT&CK](https://attack.mitre.org/)
- [Defender XDR advanced hunting](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-overview)
- [Microsoft Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/)
- [AWS CloudTrail](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-user-guide.html)
