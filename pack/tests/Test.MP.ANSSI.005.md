This test checks that the core directory objects required to analyze privileged access in Active Directory—`AdminSDHolder`, `Administrator` (RID 500), `krbtgt` (RID 502), `Domain Admins` (RID 512), `Schema Admins` (RID 518), and `Enterprise Admins` (RID 519)—can be located and have their security descriptors read.

#### Why this matters

If the scanning account cannot see these objects or read their DACLs, downstream privilege and ACL checks become blind to who controls the domain. While this does not prove a vulnerability by itself, missing read access can result from deliberate ACL hardening or an attacker hiding backdoor permissions on Tier 0 objects.

#### Remediation

1. Open **Active Directory Users and Computers** (with **View > Advanced Features** enabled) or **ADSI Edit** and inspect the **Security** tab (and parent containers) of any object listed in the results.
2. Remove unexpected **Deny** ACEs or restore missing **Read** permissions so standard/audit accounts or administrators can read the security descriptor.
3. If running Maester directly on a domain controller, launch PowerShell in an elevated session so User Account Control (UAC) does not filter administrative group memberships from the process token.

#### Scope and notes

- **Search scope:** Searches one level under `CN=System,<domain>` (with `cn=AdminSDHolder`) and searches the domain naming context by `objectSid` for RIDs `500`, `502`, and `512` (plus `518` and `519` when auditing the forest root domain) to remain independent of localized group names.
- **Pass/fail conditions:** Fails if an object is missing, returns `noSuchObject`, omits its security descriptor, or has an unparseable DACL.
- **Skipped conditions:** Skips if the domain, its SID, or RootDSE cannot be read, or if a search fails for a reason other than `noSuchObject` (such as a connection or bind error).
- **Not checked:** Group membership lists, non-DACL attributes, and the SACL (which requires elevated audit privileges).
- **Multi-domain forests:** In a child domain, `Schema Admins` and `Enterprise Admins` reside in the forest root domain and are not returned by a child DC; run the pack against the forest root domain as well.
- **LDAP queries & credentials:** Uses the pack's read-only LDAP fallback as the current process identity; see [Methodology](../METHODOLOGY.md#read-only-ldap-fallback).

#### References

- [ANSSI Active Directory checkpoints: Critical objects unavailable](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_critical_objects)
- [Microsoft: MS-ADTS, LDAP_SERVER_SD_FLAGS_OID](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/3888c2b7-35b9-45b7-afeb-b772aa932dd0)
- [Microsoft Learn: Appendix C, Protected accounts and groups in Active Directory](https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)

<!--- Results --->

%TestResult%
