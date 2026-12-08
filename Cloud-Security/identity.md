# Cloud identity investigation

Hypothesis: an unexpected privileged role assignment or application credential change precedes unauthorized access.

Azure/Entra: inspect AuditLogs for role assignment, application credential and consent changes; correlate service principal sign-ins and resource audit logs. Review actor, target, scopes, approval, source and subsequent access.

AWS: inspect CloudTrail for CreateAccessKey, AttachRolePolicy, PutRolePolicy and AssumeRole. Correlate principal ARN, session issuer, source IP, user agent and subsequent resource access. Confirm whether events succeeded.

Containment: coordinate credential revocation, session invalidation and privilege removal; preserve logs first where feasible. Validate service dependencies and recovery.

ATT&CK: T1098 (Account Manipulation), T1078.004 (Cloud Accounts) where supported.
