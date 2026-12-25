# HuntBeyond detection query catalog

Original research queries organised for Microsoft Defender XDR, Microsoft Sentinel and Azure Resource Graph. Layout is informed by the platform-first navigation seen in [SlimKQL](https://github.com/SlimKQL/Hunting-Queries-Detection-Rules); **the query text and annotations here are independently written, not copied from that repository.**

> **Status:** Research candidates. Queries are not tenant-validated or production-ready. Telemetry and column availability can vary.

## Catalog (core queries)

| Platform | Detection / hunt | ATT&CK or purpose |
|---|---|---|
| Azure | [Azure Resource Graph public blob access settings](Azure/arg-storage-public-blob.kql) | Exposure inventory (not ATT&CK detection) |
| Azure | [Azure Resource Graph public IP inventory](Azure/arg-public-ip-visibility.kql) | Exposure inventory (not ATT&CK detection) |
| DefenderXDR | [7-Zip archive creation review](DefenderXDR/archive-before-transfer.kql) | T1560.001 |
| DefenderXDR | [Active Directory discovery utilities](DefenderXDR/domain-enumeration-commands.kql) | T1018, T1069.002 |
| DefenderXDR | [BITSAdmin transfer command](DefenderXDR/bitsadmin-transfer.kql) | T1105 |
| DefenderXDR | [Browser launching script interpreter](DefenderXDR/browser-to-interpreter.kql) | T1204, T1059 |
| DefenderXDR | [CertUtil URL cache retrieval](DefenderXDR/certutil-download.kql) | T1105 |
| DefenderXDR | [Conhost headless process argument](DefenderXDR/suspicious-headless-conhost.kql) | T1059 |
| DefenderXDR | [Linux authorized_keys file modifications](DefenderXDR/linux-ssh-key-write.kql) | T1098.004 |
| DefenderXDR | [Linux download-to-shell execution patterns](DefenderXDR/linux-curl-shell.kql) | T1059.004, T1105 |
| DefenderXDR | [Multiple service principals signing in from the same IP](DefenderXDR/entra-multiple-service-principals-same-ip.kql) | T1078.004 (context dependent); [investigation guide](Cloud-Security/spn-shared-ip.md) |
| DefenderXDR | [MSHTA command with remote content](DefenderXDR/remote-mshta.kql) | T1218.005 |
| DefenderXDR | [Office spawning command interpreters](DefenderXDR/office-macro-interpreter-chain.kql) | T1059 |
| DefenderXDR | [Potential ClickFix shell launch from Explorer](DefenderXDR/clickfix-shell-from-explorer.kql) | T1204, T1059 |
| DefenderXDR | [PowerShell encoded command execution](DefenderXDR/powershell-encoded-command.kql) | T1059.001, T1027 |
| DefenderXDR | [Rare outbound IPv4 destinations](DefenderXDR/rare-external-ip-connections.kql) | T1071 |
| DefenderXDR | [Rclone invocation for transfer review](DefenderXDR/rclone-command.kql) | T1567 |
| DefenderXDR | [Regsvr32 remote scriptlet invocation](DefenderXDR/regsvr32-scriptlet.kql) | T1218.010 |
| DefenderXDR | [Rundll32 suspicious scripting entry points](DefenderXDR/rundll32-unusual-entrypoints.kql) | T1218.011 |
| DefenderXDR | [Scheduled task creation from command line](DefenderXDR/suspicious-schtasks.kql) | T1053.005 |
| DefenderXDR | [Service creation with script interpreters](DefenderXDR/service-creation-script.kql) | T1543.003 |
| DefenderXDR | [Uncommon remote support tools executing](DefenderXDR/suspicious-inbound-remote-tool.kql) | T1219 |
| DefenderXDR | [WMI remote process creation attempts](DefenderXDR/wmi-remote-process-create.kql) | T1047 |
| Sentinel | [AWS IAM access key creation](Sentinel/aws-iam-key-created.kql) | T1098.001 |
| Sentinel | [Azure RBAC assignment writes](Sentinel/azure-rbac-grant.kql) | T1098 |
| Sentinel | [Entra privileged role assignment audit](Sentinel/entra-privileged-role-grant.kql) | T1098 |
| Sentinel | [Multi-account sign-in failures from IP](Sentinel/entra-failed-signin-spray.kql) | T1110.003 |
| Sentinel | [OAuth delegated permission grants](Sentinel/entra-oauth-consent-events.kql) | T1098 |
| Sentinel | [Service principal and app credential changes](Sentinel/entra-app-credential-changes.kql) | T1098.001 |
| Legacy KQL | [Obfuscated IPv4 in LOLBin command lines](Detection-Engineering/KQL/numeric-ipv4.kql) | T1027 (context dependent); see [network corroboration guide](Threat-Hunting/clickfix.md) |
| Legacy KQL | [Office child interpreter](Detection-Engineering/KQL/office-child-process.kql) | T1059 |

## Method

1. Select the correct engine. **DefenderXDR** uses Defender Advanced Hunting. **Sentinel** uses Log Analytics workspace tables, and **Azure** uses Azure Resource Graph Explorer.
2. Confirm source data and permissions before interpreting missing matches.
3. Run a small historical sample, baseline legitimate activity, and validate known-safe test events.
4. Review evidence, adjust thresholds and joins, capture false positives, and version your revisions.
5. Publish only after peer review, privacy review and production-specific validation.

## Additional research

- [Threat-hunting case study: ClickFix and numeric IPv4](Threat-Hunting/clickfix.md)
- [Cloud identity investigation playbook](Cloud-Security/identity.md)
- [RBCD investigation](Active-Directory/rbcd.md)
- [SPL & Sigma analytics](Detection-Engineering/README.md)
- [Incident-response playbook](Incident-Response/playbook.md)
- [MITRE ATT&CK coverage notes](MITRE-ATTACK/coverage.md)
- [Local Python utility and tests](Python-Tools/ipv4.py)

## Ethics & attribution

Do not commit credentials, production customer data or internal case identifiers. ATT&CK mappings are candidate mappings, not claims of complete technique coverage. Original query material is published under the terms of this repository; the SlimKQL link is architectural inspiration only.

## Research expansion

| Platform | Query | ATT&CK or purpose |
|---|---|---|
| DefenderXDR | [Run dialog history modifications](DefenderXDR/run-dialog-history.kql) | T1204 |
| DefenderXDR | [IIS worker spawning interpreters](DefenderXDR/sharepoint-worker-child.kql) | T1190, T1059 |
| DefenderXDR | [ASPX writes under SharePoint directories](DefenderXDR/sharepoint-aspx-write.kql) | T1505.003 |
| DefenderXDR | [VS Code process launching shell](DefenderXDR/vscode-extension-shell.kql) | T1059 |
| DefenderXDR | [Script files written to temporary directories](DefenderXDR/script-temp-file.kql) | T1105 |
| DefenderXDR | [Registry Run key modifications](DefenderXDR/registry-run-persistence.kql) | T1547.001 |
| DefenderXDR | [SSH remote or dynamic forwarding review](DefenderXDR/ssh-tunnel-review.kql) | T1572 |
| DefenderXDR | [Browser credential database file activity](DefenderXDR/browser-credential-store-access.kql) | T1555.003 |
| DefenderXDR | [PowerShell reflective loading indicators](DefenderXDR/powershell-dotnet-loading.kql) | T1620 |
| Sentinel | [RBCD attribute change](Sentinel/rbcd-directory-change.kql) | T1098 |
| Sentinel | [High service ticket request volume](Sentinel/kerberos-service-ticket-volume.kql) | T1558.003 |
| Sentinel | [AWS IAM policy attachment or update](Sentinel/aws-policy-change.kql) | T1098 |
| Sentinel | [AWS SES identity creation and verification](Sentinel/aws-ses-identity-change.kql) | Cloud abuse review |
| Sentinel | [Azure VM Run Command operations](Sentinel/azure-vm-run-command.kql) | T1651 |
| Sentinel | [Cosmos DB key listing operations](Sentinel/cosmos-key-access.kql) | T1552 |
| Sentinel | [AWS security group ingress changes](Sentinel/aws-security-group-change.kql) | T1562.007 |
| Azure | [VM inventory for owner-led exposure review](Azure/arg-sharepoint-vm-inventory.kql) | Inventory |

[Research series and investigation hypotheses](Threat-Hunting/research-series.md)

## NemesIIS research candidates

[Investigation guide and limitations](Threat-Hunting/nemesiis.md)

| Platform | Query | Purpose |
|---|---|---|
| DefenderXDR | [vulnerability](DefenderXDR/nemesiis-vulnerability.kql) | Inventory |
| DefenderXDR | [compiler](DefenderXDR/nemesiis-compiler.kql) | Compilation baseline |
| DefenderXDR | [compiler-correlation](DefenderXDR/nemesiis-compiler-correlation.kql) | Execution correlation |
| DefenderXDR | [recon](DefenderXDR/nemesiis-recon.kql) | Discovery |
| DefenderXDR | [webshell](DefenderXDR/nemesiis-webshell.kql) | T1505.003 |
| DefenderXDR | [machine-key](DefenderXDR/nemesiis-machine-key.kql) | Configuration access |
| DefenderXDR | [network](DefenderXDR/nemesiis-network.kql) | Outbound review |
| DefenderXDR | [reported-iocs](DefenderXDR/nemesiis-reported-iocs.kql) | Unverified indicators |
| Splunk | [WAF patterns](Detection-Engineering/SPL/nemesiis-waf.spl) | T1190 candidate |

## IIS2Bleed research candidates

[Investigation guide](Threat-Hunting/iis2bleed.md)

- [iis2bleed-exposure.kql](DefenderXDR/iis2bleed-exposure.kql)
- [iis2bleed-worker-execution.kql](DefenderXDR/iis2bleed-worker-execution.kql)
- [iis2bleed-webshell.kql](DefenderXDR/iis2bleed-webshell.kql)
- [iis2bleed-outbound.kql](DefenderXDR/iis2bleed-outbound.kql)
- [iis2bleed-http-correlation.kql](Sentinel/iis2bleed-http-correlation.kql)
- [iis2bleed-bugcheck.kql](Sentinel/iis2bleed-bugcheck.kql)
- [iis2bleed-http-correlation.spl](Detection-Engineering/SPL/iis2bleed-http-correlation.spl)
