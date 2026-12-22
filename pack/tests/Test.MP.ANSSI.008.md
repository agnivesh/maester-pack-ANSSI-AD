This test checks that no Active Directory account has Kerberos constrained delegation (`msDS-AllowedToDelegateTo`) targeting a domain controller, the `krbtgt` service, or any service on a privileged account.

#### Why this matters

Constrained delegation lets an account obtain Kerberos service tickets on behalf of any user who authenticates to it for the service principal names (SPNs) listed in `msDS-AllowedToDelegateTo`. If an attacker compromises an account that can delegate to a domain controller, `krbtgt`, or a privileged service, they can impersonate privileged users (such as Domain Admins) to that target and compromise the domain or forest.

#### Remediation

For each account listed in the result, remove every privileged target SPN from its `msDS-AllowedToDelegateTo` attribute:

- **GUI:** Open **Active Directory Users and Computers** (`dsa.msc`), open the account's **Properties** > **Delegation** tab, and remove the privileged SPNs (or select **Do not trust this user/computer for delegation** if delegation is no longer required).
- **PowerShell:** Remove specific SPNs with `Set-ADObject`:

```powershell
Set-ADObject -Identity '<distinguished name>' -Remove @{ 'msDS-AllowedToDelegateTo' = '<SPN>' }
```

Also review whether protocol transition (`TRUSTED_TO_AUTH_FOR_DELEGATION`) is enabled on the account and restrict it if unnecessary.

#### Scope and notes

- **Target matching:** Flags any SPN whose service class is `krbtgt`, whose host matches a domain controller or RODC (DNS name, short name, or `HOST/` alternate name mapped via `sPNMappings`), whose full SPN matches a DC SPN (including DC GUID targets such as `ldap/<guid>._msdcs.<forest>` or replication SPNs), or whose target matches a privileged account's SPN, `HOST/` SPN host, or privileged computer's DNS/short name. Domain controllers in other forest domains are matched by DNS/short name from Configuration partition entries.
- **Account state and protocol transition overlap:** Evaluates all user, computer, and service accounts with `msDS-AllowedToDelegateTo`, including disabled accounts (which could be re-enabled) and accounts with or without protocol transition (`TRUSTED_TO_AUTH_FOR_DELEGATION`). Protocol transition is audited separately in `MP.ANSSI.010`, which covers protocol transition only to domain controllers or `krbtgt`, whereas `MP.ANSSI.008` also flags protocol-transition accounts targeting other privileged-account services; resource-based constrained delegation and unconstrained delegation are audited in `MP.ANSSI.009` and `MP.ANSSI.011`.
- **Exclusions and cross-domain limits:** Sensitive non-DC servers whose accounts are not in privileged groups (such as CAs or Tier 0 jump hosts) are not automatically flagged, nor are IP-based or unregistered DNS alias targets. Because `msDS-AllowedToDelegateTo` is not replicated to the Global Catalog, each domain must be scanned separately. In child domains, accounts privileged only through forest-root Enterprise Admins are not fully assessed, so run this check against the forest root as well.
- **Methodology:** Privileged principal resolution, read-only LDAP collection (including the `Connect-Maester` credential caveat and unreadable-attribute behavior), List Object mode (`dSHeuristics`), and multi-domain forest boundaries are documented in [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Constrained authentication delegation to privileged service](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_delegation_a2d2)
- [Microsoft: Kerberos constrained delegation overview](https://learn.microsoft.com/windows-server/security/kerberos/kerberos-constrained-delegation-overview)
- [Microsoft: ms-DS-Allowed-To-Delegate-To attribute](https://learn.microsoft.com/windows/win32/adschema/a-msds-allowedtodelegateto)
- [Microsoft: sPNMappings attribute](https://learn.microsoft.com/windows/win32/adschema/a-spnmappings)
- [Microsoft: Access checks on search (MS-ADTS 3.1.1.4.3)](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/8271b44d-a755-4872-a762-1ac57152099d)
- [Microsoft Defender for Identity: Unsecure Kerberos delegation](https://learn.microsoft.com/defender-for-identity/security-posture-assessments/accounts#unsecure-kerberos-delegation)

<!--- Results --->

%TestResult%
