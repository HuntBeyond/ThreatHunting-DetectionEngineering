# HuntBeyond | Threat Hunting & Detection Engineering

> Beyond indicators. Into adversary behaviour.

[![Offline utility tests](https://github.com/HuntBeyond/ThreatHunting-DetectionEngineering/actions/workflows/tests.yml/badge.svg)](https://github.com/HuntBeyond/ThreatHunting-DetectionEngineering/actions/workflows/tests.yml)

**Rahul Reddy Challa | Security Research Portfolio**

Independent defensive research focused on enterprise threat hunting, incident response, detection engineering and cloud security.

## Start here

| Research | Resource |
|---|---|
| Obfuscated IPv4 and ClickFix | [Hunt](Threat-Hunting/clickfix.md) |
| Endpoint analytics | [KQL](Detection-Engineering/KQL/) · [Sigma](Detection-Engineering/Sigma/) · [SPL](Detection-Engineering/SPL/) |
| Cloud identity | [Investigation](Cloud-Security/identity.md) |
| Kerberos delegation | [RBCD](Active-Directory/rbcd.md) |
| Incident response | [Playbook](Incident-Response/playbook.md) |
| Forensics | [Evidence checklist](Digital-Forensics/evidence.md) |
| SOC leadership | [Metrics](SOC-Playbooks/metrics.md) |
| Offline analysis | [IPv4 normalizer](Python-Tools/ipv4.py) |

## Research standards
Hypothesis → telemetry validation → hunt → evidence correlation → tuning → peer review → deployment → measurement.

All examples are independent, synthetic or generic. No employer or customer telemetry, internal identifiers or confidential incident details are included. Detection queries are draft candidates, not production-validated rules. Review permissions, retention, schema and false positives before deployment.

## Local testing
Run `python -m unittest discover -s tests -v` from the repository root. No external dependencies are required for the Python utility.

## References
- [MITRE ATT&CK](https://attack.mitre.org/)
- [Microsoft Defender advanced hunting](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-overview)
- [Sigma specification](https://sigmahq.io/)
- [AWS CloudTrail](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-user-guide.html)

## Detection coverage
See the [coverage matrix](MITRE-ATTACK/coverage.md) for draft analytics and validation status.

## Contributing
See [contribution guidance](CONTRIBUTING.md).
