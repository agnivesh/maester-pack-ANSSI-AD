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

Most tests use the data that Maester collects. MP.ANSSI.031 and MP.ANSSI.061 also need the
primary group of the user accounts, which Maester does not collect, so the pack reads it with one
read-only LDAP search. The search uses the domain controller and the TLS mode of Maester's
connection, and binds with no credential, as the identity that runs Maester. A credential given to
Maester is not used. When the read fails, the users are not assessed and the result says why.

## Tests (29)

| ID | Title |
| --- | --- |
| MP.ANSSI.006 | Domain controller computer accounts should have consistent attributes |
| MP.ANSSI.007 | Domain controllers should not run an obsolete operating system |
| MP.ANSSI.011 | Only domain controllers should be trusted for unconstrained delegation |
| MP.ANSSI.016 | The dSHeuristics attribute should not hold dangerous settings |
| MP.ANSSI.017 | The forest functional level should be at least Windows Server 2016 |
| MP.ANSSI.019 | Domain controller passwords should be changed at least every 45 days |
| MP.ANSSI.020 | Domain controllers should authenticate at least every 45 days |
| MP.ANSSI.031 | No account should have a non-default primary group below 1000 |
| MP.ANSSI.035 | Outbound domain trust relationships should be filtered (quarantined) |
| MP.ANSSI.036 | Outbound forest trust relationships should not have SID history enabled |
| MP.ANSSI.037 | No more than 25% of enabled accounts should be dormant |
| MP.ANSSI.041 | No more than 10% of accounts should have a never-expiring password |
| MP.ANSSI.042 | The Guest account should be disabled |
| MP.ANSSI.043 | User accounts should not be restricted to Kerberos DES encryption |
| MP.ANSSI.044 | Kerberos preauthentication should be required for enabled accounts |
| MP.ANSSI.045 | The krbtgt account password should be changed at least once a year |
| MP.ANSSI.046 | Server passwords should be changed at least every 90 days |
| MP.ANSSI.047 | Cluster account passwords should be changed at least every 3 years |
| MP.ANSSI.048 | Managed service accounts should have changed their password within 90 days |
| MP.ANSSI.053 | No SID history should hold a well-known or privileged SID |
| MP.ANSSI.054 | SYSVOL should be replicated with DFS Replication instead of NTFRS |
| MP.ANSSI.055 | Trust account passwords should be changed at least once a year |
| MP.ANSSI.059 | Servers should authenticate at least every 90 days |
| MP.ANSSI.060 | Server passwords should be changed at least every 45 days |
| MP.ANSSI.061 | No account should have a modified primary group |
| MP.ANSSI.064 | Domain passwords should not be stored with reversible encryption |
| MP.ANSSI.070 | Users, computers and groups should not have a SID history |
| MP.ANSSI.071 | Inbound trust relationships should not allow Kerberos delegation |
| MP.ANSSI.075 | Authenticated users should not be able to join computers to the domain |
