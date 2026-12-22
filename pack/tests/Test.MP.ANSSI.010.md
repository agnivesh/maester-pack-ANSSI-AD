This test checks that no account has Kerberos constrained delegation with protocol transition (`TRUSTED_TO_AUTH_FOR_DELEGATION`) targeting a domain controller or the `krbtgt` service.

#### Why this matters

Constrained delegation allows an account to impersonate users when authenticating to services listed in `msDS-AllowedToDelegateTo`. When protocol transition (`0x1000000`, "Use any authentication protocol") is also enabled, an attacker who compromises the account can use **S4U2Self** and **S4U2Proxy** to obtain service tickets as any user—including Domain or Enterprise Admins—without that user ever authenticating to the service. Targeting a domain controller or `krbtgt` grants full control over the domain or forest.

#### Remediation

For each account in the result, remove every SPN targeting a domain controller or `krbtgt` from `msDS-AllowedToDelegateTo` using the **Delegation** tab in Active Directory Users and Computers or PowerShell:

```powershell
Set-ADObject -Identity '<distinguished name>' -Remove @{ 'msDS-AllowedToDelegateTo' = '<SPN>' }
```

If protocol transition is not required, select **Use Kerberos only** on the **Delegation** tab (or clear `TRUSTED_TO_AUTH_FOR_DELEGATION` via `Set-ADAccountControl -TrustedToAuthForDelegation $false`).

#### Scope and notes

- **Evaluated targets:** Matches `msDS-AllowedToDelegateTo` SPNs (`service/host[:port][/name]`, case-insensitive) where the service class is `krbtgt`, or the host/full SPN matches a writable DC or RODC of the domain (including alternate names registered via `netdom computername /add`, which map through `sPNMappings`, and GUID-based SPNs such as `ldap/<guid>._msdcs.<forest>` or replication `E3514235-4B06-11D1-AB04-00C04FC2DCD2/<guid>/<domain>`). DCs of other domains in the forest are also matched by DNS name or short name (unless an ordinary computer in the scanned domain shares that short name) and labeled with their domain.
- **Disabled accounts:** Reported, because re-enabling the account immediately restores the delegation risk.
- **Sibling check:** `MP.ANSSI.008` reports all constrained delegation to these privileged services, with or without protocol transition.
- **What is not checked:** SPNs referencing a DC by IP address or unregistered DNS alias; `krbtgt` host parts (default `kadmin/changepw` names no server); cross-domain DC targets by IP, alias, or GUID; and accounts in other domains (`msDS-AllowedToDelegateTo` is not replicated to the Global Catalog—run the pack against each domain).
- **Fail-closed conditions:** Skips if computers, DC entries, or the `msDS-AllowedToDelegateTo` LDAP search fail or return no DC account. Delegating accounts missing `msDS-AllowedToDelegateTo` (unless `TRUSTED_TO_AUTH_FOR_DELEGATION` is confirmed absent) or missing `userAccountControl` on an account delegating to a DC or `krbtgt`, DC entries missing a host name (whenever any account may have protocol transition), or unresolvable GUID-form targets when cross-domain/unreturned DC entries or DC entries missing a host name exist prevent a pass (skipping if no other findings, or failing with unassessed counts).
- **Shared collection & visibility:** Uses read-only LDAP fallback for `msDS-AllowedToDelegateTo` (subject to the `Connect-Maester` credential caveat), List Object mode (`dSHeuristics`), and `List Contents` container limits; see [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Constrained delegation with protocol transition to a privileged service](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_delegation_t2a4d)
- [Microsoft: Kerberos constrained delegation overview](https://learn.microsoft.com/windows-server/security/kerberos/kerberos-constrained-delegation-overview)
- [Microsoft: sPNMappings attribute](https://learn.microsoft.com/windows/win32/adschema/a-spnmappings)
- [Microsoft: Use the UserAccountControl flags to manipulate user account properties](https://learn.microsoft.com/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)
- [Microsoft Defender for Identity: Unsecure Kerberos delegation](https://learn.microsoft.com/defender-for-identity/security-posture-assessments/accounts#unsecure-kerberos-delegation)
- [Microsoft: Access checks on search (MS-ADTS 3.1.1.4.3)](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/8271b44d-a755-4872-a762-1ac57152099d)
- [Microsoft: Checking Object Visibility (MS-ADTS 5.1.3.3.6)](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/4a7705f7-c61e-4020-86a7-41a44fb233e5)

<!--- Results --->

%TestResult%
