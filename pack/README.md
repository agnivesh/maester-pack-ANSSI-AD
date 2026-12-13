# ANSSI Active Directory

A [Maester Pack](https://maester.dev/docs/packs) with checks for Active Directory, written from
the ANSSI and CERT-FR checklist "Points de contrôle Active Directory" (CERTFR-2020-DUR-001, last updated
17 April 2024, Licence Ouverte v2.0). Each test page links to the checkpoint it follows. See NOTICE.md.

**Status: early, not released.** These checks have passed unit tests on mocked data only. They have not
yet been run against a real directory. Do not rely on them yet.

```powershell
Install-MtPack agnivesh/maester-pack-ANSSI-AD/pack
Connect-Maester -Service ActiveDirectory
Invoke-Maester -Pack ANSSI
```

## What the pack reads itself

27 of the 75 tests use only the data that Maester collects. The other 48 also need data that Maester
does not collect, such as the members of groups, the permissions of objects, certificates and DNS
zones, so the pack reads it with its own LDAP searches. These searches only read. They use the domain
controller and the TLS mode of Maester's connection, and bind with no credential, as the identity
that runs Maester. A credential given to Maester is not used. When the pack read something, the
result names that identity. When a read fails, the test does not pass on the missing data: it is
skipped and says why, or, when it found a problem anyway, fails and says what it could not assess.

Run Maester as a member of Domain Admins of the domain you scan. With an ordinary account some tests
are skipped: by default it cannot read the permissions of the DPAPI backup keys (MP.ANSSI.025) and of
the KDS root keys (MP.ANSSI.026), or the fine-grained password policies (MP.ANSSI.050). The KDS root
keys are readable only for Enterprise Admins and for Domain Admins of the forest root domain.

Maester reads one domain per run. Run the pack against every domain of the forest. Some tests assess
the forest root domain only. In a child domain, the tests of privileged accounts cannot see who is in
the Enterprise Admins group of the root, and the result says so. The run against the root judges the
members that belong to the root; a member from a child domain is named there and prevents a pass.

## Tests (75)

The level is ANSSI's, from 1 (most severe) to 4; several levels mean that it depends on what the test
finds. Coverage says how much of ANSSI's checkpoint the test covers. What a Partial test leaves out is
in [COVERAGE.csv](https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/COVERAGE.csv) and on the
page of the test.

| ID | Title | ANSSI level | Coverage |
| --- | --- | --- | --- |
| MP.ANSSI.001 | Only privileged principals should control the certification authority objects | 1 | Full |
| MP.ANSSI.002 | Only privileged principals should be able to change certificate templates | 1/2 | Full |
| MP.ANSSI.003 | Ordinary accounts should not be able to name a logon certificate | 1 | Full |
| MP.ANSSI.004 | CA certificates in Active Directory should use strong keys and signatures | 1/2/3 | Partial |
| MP.ANSSI.005 | The objects that every analysis of the domain needs should be readable | 1 | Partial |
| MP.ANSSI.006 | Domain controller computer accounts should have consistent attributes | 1 | Partial |
| MP.ANSSI.007 | Domain controllers should not run an obsolete operating system | 1 | Full |
| MP.ANSSI.008 | No account should have constrained delegation to a privileged service | 1 | Partial |
| MP.ANSSI.009 | No privileged account should allow resource-based constrained delegation | 1 | Partial |
| MP.ANSSI.010 | No account should have protocol transition to a domain controller | 1 | Partial |
| MP.ANSSI.011 | Only domain controllers should be trusted for unconstrained delegation | 1 | Full |
| MP.ANSSI.012 | Display specifiers should not run programs from file servers outside SYSVOL | 1 | Full |
| MP.ANSSI.013 | DnsAdmins should have only privileged members and be controlled by them | 1 | Full |
| MP.ANSSI.014 | DNS zones should accept only secure dynamic updates | 1/3 | Partial |
| MP.ANSSI.015 | Privileged accounts should not have passwords that never expire | 1 | Full |
| MP.ANSSI.016 | The dSHeuristics attribute should not hold dangerous settings | 1/2/3 | Full |
| MP.ANSSI.017 | The forest functional level should be at least Windows Server 2016 | 1/3/4 | Full |
| MP.ANSSI.018 | Privileged accounts should require Kerberos preauthentication | 1 | Full |
| MP.ANSSI.019 | Domain controller passwords should be changed at least every 45 days | 1 | Full |
| MP.ANSSI.020 | Domain controllers should authenticate at least every 45 days | 1 | Full |
| MP.ANSSI.021 | Privileged accounts should change their password at least every 3 years | 1 | Full |
| MP.ANSSI.022 | Only privileged principals should have dangerous rights on AdminSDHolder | 1/2 | Full |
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
| MP.ANSSI.034 | Privileged user accounts should not have a service principal name | 1 | Partial |
| MP.ANSSI.035 | Outbound domain trust relationships should be filtered (quarantined) | 1 | Full |
| MP.ANSSI.036 | Outbound forest trust relationships should not have SID history enabled | 1 | Full |
| MP.ANSSI.037 | No more than 25% of enabled accounts should be dormant | 1 | Partial |
| MP.ANSSI.038 | The domain preparation should not be at revision 15 | 2 | Full |
| MP.ANSSI.039 | The Pre-Windows 2000 Compatible Access group should not include Anonymous Logon | 2 | Full |
| MP.ANSSI.040 | Domain controllers should only support AES for Kerberos | 2/3/4 | Full |
| MP.ANSSI.041 | No more than 10% of accounts should have a never-expiring password | 2 | Full |
| MP.ANSSI.042 | The Guest account should be disabled | 2 | Full |
| MP.ANSSI.043 | User accounts should not be restricted to Kerberos DES encryption | 2 | Full |
| MP.ANSSI.044 | Kerberos preauthentication should be required for every account | 2 | Full |
| MP.ANSSI.045 | The krbtgt account password should be changed at least once a year | 2 | Full |
| MP.ANSSI.046 | Server passwords should be changed at least every 90 days | 2 | Full |
| MP.ANSSI.047 | Cluster account passwords should be changed at least every 3 years | 2 | Full |
| MP.ANSSI.048 | Managed service accounts should have changed their password within 90 days | 2 | Partial |
| MP.ANSSI.049 | Only privileged principals should be able to link GPOs to privileged accounts | 2 | Partial |
| MP.ANSSI.050 | Privileged user accounts should have a strong password policy | 2 | Full |
| MP.ANSSI.051 | Members of privileged groups should have adminCount set to 1 | 2 | Full |
| MP.ANSSI.052 | No privileged account should be revealed on a read-only domain controller | 2 | Full |
| MP.ANSSI.053 | No SID history should hold a well-known or privileged SID | 2 | Partial |
| MP.ANSSI.054 | SYSVOL should be replicated with DFS Replication instead of NTFRS | 2 | Partial |
| MP.ANSSI.055 | Trust account passwords should be changed at least once a year | 2 | Full |
| MP.ANSSI.056 | Pre-Windows 2000 Compatible Access should only include Authenticated Users | 3 | Full |
| MP.ANSSI.057 | Service accounts should declare support for Kerberos AES encryption | 3 | Full |
| MP.ANSSI.058 | Objects should be owned only by the domain administrators or SYSTEM | 3 | Partial |
| MP.ANSSI.059 | Servers should authenticate at least every 90 days | 3 | Full |
| MP.ANSSI.060 | Server passwords should be changed at least every 45 days | 3 | Full |
| MP.ANSSI.061 | No account should have a modified primary group | 3 | Full |
| MP.ANSSI.062 | Privileged user accounts should be members of Protected Users | 3 | Full |
| MP.ANSSI.063 | Privileged accounts should not store passwords with reversible encryption | 3 | Full |
| MP.ANSSI.064 | Domain passwords should not be stored with reversible encryption | 3 | Full |
| MP.ANSSI.065 | Each RODC never-reveal list should hold the default privileged groups | 3 | Full |
| MP.ANSSI.066 | The reveal list of an RODC should not hold privileged accounts or groups | 3 | Full |
| MP.ANSSI.067 | The Allowed RODC Password Replication Group should be empty | 3 | Full |
| MP.ANSSI.068 | The Denied RODC Password Replication Group should keep its default members | 3 | Partial |
| MP.ANSSI.069 | Every RODC krbtgt account should be linked to a domain controller | 3 | Full |
| MP.ANSSI.070 | Users, computers and groups should not have a SID history | 3 | Full |
| MP.ANSSI.071 | Inbound trust relationships should not allow Kerberos delegation | 3 | Full |
| MP.ANSSI.072 | Group nesting should not contain loops | 4 | Full |
| MP.ANSSI.073 | Privileged accounts should be in an enforced authentication policy silo | 4 | Full |
| MP.ANSSI.074 | Passwords of smart card only accounts should expire | 4 | Full |
| MP.ANSSI.075 | Authenticated users should not be able to join computers to the domain | 4 | Full |
