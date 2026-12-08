# Resource-based constrained delegation investigation

Hypothesis: unauthorized modification of msDS-AllowedToActOnBehalfOfOtherIdentity permits unexpected delegation to a computer account.

Review domain controller event 5136 where directory service change auditing and appropriate SACLs are enabled. Identify the modified object, actor and old/new security descriptor. Resolve trustee SIDs and compare against approved delegation configuration. Correlate Kerberos service ticket events (4769), authentication and endpoint activity. Ticket events alone do not prove abuse.

False positives: approved application deployment and delegated administration. Preserve configuration and audit evidence; coordinate restoration with identity owners.
