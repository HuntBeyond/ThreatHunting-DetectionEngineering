# HuntBeyond 🛰️ | Hunting Queries & Detection Engineering

**Beyond Indicators. Into Adversary Behaviour.**

[![Offline utility tests](https://github.com/HuntBeyond/ThreatHunting-DetectionEngineering/actions/workflows/tests.yml/badge.svg)](https://github.com/HuntBeyond/ThreatHunting-DetectionEngineering/actions/workflows/tests.yml) [![GitHub repository](https://img.shields.io/badge/Research-Threat%20Hunting-blue)](CATALOG.md) [![KQL](https://img.shields.io/badge/Queries-KQL-7952B3)](DefenderXDR/)

A defender-first, independent library of **KQL hunting queries, detection rules, SOC investigation guides and practical security research**, maintained under the HuntBeyond research identity.

## 🔎 Explore the hunting library

| Engine | Focus | Open |
|---|---|---|
| Microsoft Defender XDR | Endpoint behaviour, LOLBins, ClickFix, persistence, recon, exfiltration indicators | [DefenderXDR](DefenderXDR/) |
| Microsoft Sentinel | Entra ID, OAuth, privileged roles, AWS, Azure RBAC, password spraying | [Sentinel](Sentinel/) |
| Azure Resource Graph | Exposure and configuration inventory | [Azure](Azure/) |
| Detection engineering | KQL, Splunk SPL, Sigma, research standards | [Detection-Engineering](Detection-Engineering/README.md) |
| Threat hunting | Hypothesis, evidence, false positives and response | [Threat-Hunting](Threat-Hunting/clickfix.md) |
| DFIR & identity | Incident response, forensics, RBCD and cloud investigations | [IR](Incident-Response/playbook.md) · [RBCD](Active-Directory/rbcd.md) |

### 📚 [Browse the full, linked query catalog](CATALOG.md)

**62 KQL research queries** currently indexed (including 2 legacy queries), plus SPL and Sigma examples. These are draft candidates requiring review—not claims of tested detection coverage.

## Featured research

**IIS2Bleed / HTTP.sys memory disclosure:** [Hunting guide](Threat-Hunting/iis2bleed.md) · [Sentinel correlation](Sentinel/iis2bleed-http-correlation.kql) · [Splunk correlation](Detection-Engineering/SPL/iis2bleed-http-correlation.spl)

**NemesIIS / IIS exploitation (research draft):** [Hunting guide](Threat-Hunting/nemesiis.md) · [Compiler correlation KQL](DefenderXDR/nemesiis-compiler-correlation.kql) · [WAF SPL](Detection-Engineering/SPL/nemesiis-waf.spl)

**ClickFix / numeric IPv4 host obfuscation:** [Hunting guide](Threat-Hunting/clickfix.md) · [Decimal, hexadecimal and octal command-line hunt](Detection-Engineering/KQL/numeric-ipv4.kql) · [Offline IPv4 normalizer](Python-Tools/ipv4.py)

**Cloud identity abuse:** [Role assignments](Sentinel/entra-privileged-role-grant.kql) · [OAuth grants](Sentinel/entra-oauth-consent-events.kql) · [App credential changes](Sentinel/entra-app-credential-changes.kql) · [Shared-IP service principal hunt](DefenderXDR/entra-multiple-service-principals-same-ip.kql)

**Endpoint tradecraft:** [Remote MSHTA](DefenderXDR/remote-mshta.kql) · [Regsvr32 scriptlets](DefenderXDR/regsvr32-scriptlet.kql) · [PowerShell encoding](DefenderXDR/powershell-encoded-command.kql)

## How to use this repository

Open a KQL file, check **Platform** and **Telemetry** in the header, then paste into the correct hunting interface. Validate table names, permission scopes, historical coverage and local noise before use. Queries should be treated as starting points for investigation rather than automatic confirmation of malicious activity.

Each original query includes ATT&CK/purpose notes, telemetry prerequisites and tuning cautions. All examples are generic and sanitized; never publish employer/customer secrets or case evidence.

## Quality & maintenance

Python utility tests and repository-link checks run under [GitHub Actions](.github/workflows/tests.yml). Platform query execution is **not** performed by CI; tenant-specific validation remains necessary.

Research process: **Hypothesis → telemetry validation → hunt → correlation → false positive analysis → peer review → deployment → measurement.**

Contributions: [CONTRIBUTING.md](CONTRIBUTING.md) · [Research template](Research-Templates/hunt.md) · [MITRE notes](MITRE-ATTACK/coverage.md)

## Inspiration and independence

The high-level platform-first layout draws inspiration from [SlimKQL / Hunting-Queries-Detection-Rules](https://github.com/SlimKQL/Hunting-Queries-Detection-Rules). HuntBeyond queries and descriptions were independently authored; no upstream queries are represented as original work here.

## Original research series

[Explore investigation hypotheses and evidence workflows](Threat-Hunting/research-series.md) for ClickFix, SharePoint, supply chain, cloud identity, Linux and AI-assisted adversary activity.
