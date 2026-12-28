# Nexora Systems — MITRE ATT&CK Mapping

| Technique ID | Technique Name | Scenario / Stage | Artifact / Abused Configuration | Primary Control |
|---|---|---|---|---|
| `T1087` | Account Discovery | Reconnaissance (Paths A, B, C) | Enumeration of 24 users & 3 SPNs | Audit LDAP queries, honeytokens |
| `T1069` | Permission Groups Discovery | Enumeration (Paths A, B, C) | Group enumeration (`Helpdesk`, `Server Operators`) | BloodHound defense reviews |
| `T1552` | Unsecured Credentials | Path A | Cleartext `deploy.config` on `\\DC01\Deploy$` | Remove plaintext secrets; use gMSA |
| `T1558.003` | Kerberoasting | Path B | Weak SPN `svc_sql` (`MSSQLSvc/srv-app01`) | 25+ char gMSA passwords; AES Kerberos |
| `T1021` | Remote Services (WinRM/SMB) | Paths A, B, C | Lateral pivot to `SRV-APP01` / workstations | Tiered admin model; firewall rules; LAPS |
| `T1098` | Account Manipulation | Path C | `GenericAll` ACE from `Helpdesk` → `adm_srvops` | Least-privilege AD ACL audit; Protected Users |
| `T1078` | Valid Accounts | Privilege Escalation (All Paths) | `svc_deploy`, `svc_sql`, `adm_srvops`, `adm_breakglass` | MFA, PAM/JIT, disable unconstrained delegation |
