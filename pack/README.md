# ANSSI Active Directory

A [Maester pack](https://maester.dev/docs/packs) that audits an Active Directory domain against the ANSSI and CERT-FR hardening checklist [*Points de contrôle Active Directory*](https://cert.cyber.gouv.fr/uploads/ad_checklist.html) (`CERTFR-2020-DUR-001`, updated 17 April 2024, Licence Ouverte v2.0), plus 16 additional checks for common AD and ADCS attack paths. See [`NOTICE.md`](NOTICE.md) for licensing and attribution.

> [!WARNING]
> **Pre-release (`0.1.0`):** These checks pass unit tests against mocked data and have run on lab domains with Windows Server 2016 and 2019 domain controllers (`001`–`090` also on Windows Server 2022). Full lab validation is still in progress, so treat current results as pre-release.

## Installing and running

**Prerequisites:** PowerShell 7.4+ and Maester 3.0+.

```powershell
Install-MtPack agnivesh/maester-pack-ANSSI-AD/pack
Connect-Maester -Service ActiveDirectory
Invoke-Maester -Pack ANSSI -SkipBuiltIn
```

To target a specific feature area (for example, ADCS, DNS, or trusts), filter by feature:

```powershell
Invoke-Maester -Pack ANSSI -SkipBuiltIn -Feature 'certificate-services'
```

## Permissions, collection, and scope

- **Read-only LDAP fallback:** 19 checks use only the base data collected by `Connect-Maester -Service ActiveDirectory`. The other 86 run read-only LDAP queries using Maester's target DC and TLS mode, authenticating as the **current process identity** (any credential passed to `Connect-Maester` is not reused for these queries).
- **Recommended permissions:** Run as a member of **Domain Admins** in the target domain (and **Enterprise Admins** or forest-root **Domain Admins** for KDS root keys). Standard accounts can still run the pack—checks fail closed on **detected** collection gaps and skip when required data (such as DPAPI backup key ACLs, KDS root key ACLs, or fine-grained password policies) is unreadable, though silent visibility restrictions (such as containers lacking `List Contents` permission) can still leave objects unassessed even when a check passes.
- **Multi-domain forests:** Maester scans one domain per run. Run the pack against every domain in the forest, including the forest root, and review the reports together.

For full details on LDAP collection, privileged group resolution, List Object mode (`dSHeuristics`), and Exchange shared-permissions findings, see [`METHODOLOGY.md`](METHODOLOGY.md).

## Reading the results

- **ANSSI Checkpoints (`MP.ANSSI.001`–`075`):** Map directly from ANSSI's levels to Maester severities: **Level 1 (`Critical`)**, **Level 2 (`High`)**, **Level 3 (`Medium`)**, and **Level 4 (`Low`)**. When a checkpoint lists multiple levels, the highest applicable severity is used.
- **ANSSI Warnings (`MP.ANSSI.076`–`090`):** Cover points ANSSI classifies as warnings rather than vulnerabilities. They map to `Medium` for ANSSI grades 1–2 and `Low` for grades 3–4.
- **Coverage:** `Full` means the entire ANSSI checkpoint is evaluated; `Partial` indicates scope boundaries (such as forest-wide checks or scoped directory reads) documented in [`COVERAGE.csv`](https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/COVERAGE.csv) and on each check's result page.

---

## Check reference (105)

### ANSSI Checkpoints (`001`–`075`)

| ID | Title | ANSSI level | Coverage |
| --- | --- | --- | --- |
| MP.ANSSI.001 | Only privileged principals should control the certification authority objects | 1 | Full |
| MP.ANSSI.002 | Only privileged principals should be able to change certificate templates | 1/2 | Full |
| MP.ANSSI.003 | Non-privileged accounts should not be able to specify arbitrary subjects in logon certificates | 1 | Full |
| MP.ANSSI.004 | CA certificates in Active Directory should use strong keys and signatures | 1/2/3 | Partial |
| MP.ANSSI.005 | Core Active Directory objects required for security auditing should be readable | 1 | Partial |
| MP.ANSSI.006 | Domain controller computer accounts should have consistent attributes | 1 | Partial |
| MP.ANSSI.007 | Domain controllers should not run an obsolete operating system | 1 | Full |
| MP.ANSSI.008 | No account should have constrained delegation to a privileged service | 1 | Partial |
| MP.ANSSI.009 | No privileged account should allow resource-based constrained delegation | 1 | Partial |
| MP.ANSSI.010 | No account should have protocol transition to a domain controller | 1 | Partial |
| MP.ANSSI.011 | Only domain controllers should be trusted for unconstrained delegation | 1 | Full |
| MP.ANSSI.012 | Display specifiers should not run programs from file servers outside SYSVOL | 1 | Full |
| MP.ANSSI.013 | Only privileged principals should belong to or control DnsAdmins | 1 | Full |
| MP.ANSSI.014 | DNS zones should accept only secure dynamic updates | 1/3 | Partial |
| MP.ANSSI.015 | Privileged accounts should not have passwords that never expire | 1 | Full |
| MP.ANSSI.016 | The dSHeuristics attribute should not enable insecure directory settings | 1/2/4 | Full |
| MP.ANSSI.017 | The forest functional level should be at least Windows Server 2016 | 1/3/4 | Full |
| MP.ANSSI.018 | Privileged accounts should require Kerberos preauthentication | 1 | Full |
| MP.ANSSI.019 | Domain controller passwords should be changed at least every 45 days | 1 | Full |
| MP.ANSSI.020 | Domain controllers should authenticate at least every 45 days | 1 | Full |
| MP.ANSSI.021 | Privileged accounts should change their password at least every 3 years | 1 | Full |
| MP.ANSSI.022 | Only privileged principals should control AdminSDHolder | 1/2 | Full |
| MP.ANSSI.023 | Only privileged principals should control the domain controller objects | 1/2 | Full |
| MP.ANSSI.024 | Only privileged principals should control the DFSR settings of SYSVOL | 1/2 | Full |
| MP.ANSSI.025 | Only privileged principals should control the DPAPI backup keys | 1/2 | Full |
| MP.ANSSI.026 | Only privileged principals should control the KDS root keys | 1/2 | Full |
| MP.ANSSI.027 | Only privileged principals should control the naming context roots | 1/2 | Partial |
| MP.ANSSI.028 | Only privileged principals should control the schema | 1/2 | Full |
| MP.ANSSI.029 | Only privileged principals should control the MicrosoftDNS container | 1 | Full |
| MP.ANSSI.030 | Only privileged principals should control the GPOs of privileged accounts | 1 | Partial |
| MP.ANSSI.031 | No account should have a non-default primary group below 1000 | 1 | Full |
| MP.ANSSI.032 | The domain should not have too many privileged accounts | 1/2 | Partial |
| MP.ANSSI.033 | Only privileged principals should control the privileged accounts and groups | 1/2 | Partial |
| MP.ANSSI.034 | Privileged user accounts should not have a service principal name | 1 | Full |
| MP.ANSSI.035 | Outbound domain trust relationships should be filtered (quarantined) | 1 | Full |
| MP.ANSSI.036 | Outbound forest trust relationships should not have SID history enabled | 1 | Full |
| MP.ANSSI.037 | No more than 25% of enabled accounts should be dormant | 1 | Partial |
| MP.ANSSI.038 | Domain preparation should not be stuck at vulnerable revision 15 | 2 | Full |
| MP.ANSSI.039 | The Pre-Windows 2000 Compatible Access group should not include Anonymous Logon | 2 | Full |
| MP.ANSSI.040 | Domain controllers should only support AES for Kerberos | 2/3/4 | Full |
| MP.ANSSI.041 | No more than 10% of accounts should have a never-expiring password | 2 | Full |
| MP.ANSSI.042 | The Guest account should be disabled | 2 | Full |
| MP.ANSSI.043 | User accounts should not be restricted to Kerberos DES encryption | 2 | Full |
| MP.ANSSI.044 | Kerberos preauthentication should be required for every account | 2 | Full |
| MP.ANSSI.045 | The krbtgt account password should be changed at least once a year | 2 | Full |
| MP.ANSSI.046 | Server passwords should be changed at least every 90 days | 2 | Full |
| MP.ANSSI.047 | Cluster account passwords should be changed at least every 3 years | 2 | Full |
| MP.ANSSI.048 | Managed service accounts should have changed their password within 90 days | 2 | Full |
| MP.ANSSI.049 | Only privileged principals should be able to link GPOs to privileged accounts | 2 | Partial |
| MP.ANSSI.050 | Privileged user accounts should have a strong password policy | 2 | Full |
| MP.ANSSI.051 | Members of privileged groups should have adminCount set to 1 | 2 | Full |
| MP.ANSSI.052 | No privileged account should be revealed on a read-only domain controller | 2 | Full |
| MP.ANSSI.053 | No SID history should hold a well-known or privileged SID | 2 | Partial |
| MP.ANSSI.054 | SYSVOL should be replicated with DFS Replication instead of NTFRS | 2 | Full |
| MP.ANSSI.055 | Trust account passwords should be changed at least once a year | 2 | Full |
| MP.ANSSI.056 | Pre-Windows 2000 Compatible Access should only include Authenticated Users | 3 | Full |
| MP.ANSSI.057 | Service accounts should declare support for Kerberos AES encryption | 3 | Full |
| MP.ANSSI.058 | Objects should be owned only by the domain administrators or SYSTEM | 3 | Full |
| MP.ANSSI.059 | Servers should authenticate at least every 90 days | 3 | Full |
| MP.ANSSI.060 | Server passwords should be changed at least every 45 days | 3 | Full |
| MP.ANSSI.061 | No account should have a modified primary group | 3 | Full |
| MP.ANSSI.062 | Privileged user accounts should be members of Protected Users | 3 | Full |
| MP.ANSSI.063 | Privileged accounts should not store passwords with reversible encryption | 3 | Full |
| MP.ANSSI.064 | Domain passwords should not be stored with reversible encryption | 3 | Full |
| MP.ANSSI.065 | Each RODC never-reveal list should include the default privileged groups | 3 | Full |
| MP.ANSSI.066 | RODC reveal lists should not include privileged accounts or groups | 3 | Full |
| MP.ANSSI.067 | The Allowed RODC Password Replication Group should be empty | 3 | Full |
| MP.ANSSI.068 | The Denied RODC Password Replication Group should retain its default members | 3 | Full |
| MP.ANSSI.069 | Every RODC krbtgt account should be linked to a domain controller | 3 | Full |
| MP.ANSSI.070 | Users, computers and groups should not have a SID history | 3 | Full |
| MP.ANSSI.071 | Inbound trust relationships should not allow Kerberos delegation | 3 | Full |
| MP.ANSSI.072 | Group nesting should not contain loops | 4 | Full |
| MP.ANSSI.073 | Privileged accounts should be in an enforced authentication policy silo | 4 | Full |
| MP.ANSSI.074 | Passwords of smart card only accounts should expire | 4 | Full |
| MP.ANSSI.075 | Authenticated users should not be able to join computers to the domain | 4 | Full |

### ANSSI Warnings (`076`–`090`)

`MP.ANSSI.088` (default permissions in the schema) is planned and not yet implemented.

| ID | Title | ANSSI level | Coverage |
| --- | --- | --- | --- |
| MP.ANSSI.076 | The built-in Administrator account should not be used for daily tasks | 1 | Full |
| MP.ANSSI.077 | Privileged groups should not have members from outside the forest | 1 | Full |
| MP.ANSSI.078 | Cross-domain members of privileged groups should be protected in their home domain | 2 | Partial |
| MP.ANSSI.079 | Members of default groups with wide privileges should be in a protected group | 2 | Partial |
| MP.ANSSI.080 | Privileged accounts should not have a logon script | 2 | Full |
| MP.ANSSI.081 | Accounts outside the protected groups should not have adminCount set | 1/3 | Full |
| MP.ANSSI.082 | Accounts should change their password at least every 3 years | 1 | Full |
| MP.ANSSI.083 | No account should store its password with reversible encryption | 3 | Full |
| MP.ANSSI.084 | No directory object should have a timestamp in the future | 1 | Full |
| MP.ANSSI.085 | A DNS zone should be stored in a single Active Directory partition | 1 | Partial |
| MP.ANSSI.086 | Only privileged principals should hold replica installation and topology rights | 2 | Partial |
| MP.ANSSI.087 | AdminSDHolder should not inherit permissions | 2 | Full |
| MP.ANSSI.089 | No schema class should allow creating users, computers, or GPOs under a computer object | 2 | Full |
| MP.ANSSI.090 | Display specifiers should not point to scripts on SYSVOL or NETLOGON | 1 | Full |

### Additional AD Attack Paths (`101`–`116`)

These checks are outside the ANSSI checklist (see the [repository README](https://github.com/agnivesh/maester-pack-ANSSI-AD#beyond-the-anssi-checklist) for background and references). Actual severity may be lower depending on the finding.

| ID | Title | Severity |
| --- | --- | --- |
| MP.ANSSI.101 | Only privileged principals should be able to create or control a dMSA | High |
| MP.ANSSI.102 | Constrained delegation should not target unregistered SPNs (SPN-jacking) | Medium |
| MP.ANSSI.103 | Non-privileged accounts should not gain group permissions from a certificate template (ESC13) | High |
| MP.ANSSI.104 | Non-privileged accounts should not be able to enroll in any-purpose certificate templates (ESC2) | High |
| MP.ANSSI.105 | Non-privileged accounts should not be able to enroll in enrollment agent templates (ESC3) | High |
| MP.ANSSI.106 | Enabled accounts should require a password (PASSWD_NOTREQD) | Medium |
| MP.ANSSI.107 | The Entra Seamless SSO account (AZUREADSSOACC$) should be protected | High |
| MP.ANSSI.108 | Privileged account key credentials should come from known devices (Shadow Credentials) | Medium |
| MP.ANSSI.109 | LAPS password attributes should keep the confidentiality bit set | High |
| MP.ANSSI.110 | Non-privileged accounts should not be able to specify arbitrary subjects in version 1 certificate templates | High |
| MP.ANSSI.111 | Anonymous users should not have read access to the domain | High |
| MP.ANSSI.112 | Privileged user accounts should be marked as sensitive and cannot be delegated | High |
| MP.ANSSI.113 | Privileged groups should exclude non-DC computers and broad groups | Critical |
| MP.ANSSI.114 | Default domain policy should enforce lockout threshold and password length | High |
| MP.ANSSI.115 | Accounts with DCSync permissions should not have service principal names | Critical |
| MP.ANSSI.116 | Only privileged principals should be able to write msDS-KeyCredentialLink | High |
