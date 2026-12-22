This test checks that no domain controller, `krbtgt` account, or other privileged account allows resource-based constrained delegation (RBCD).

#### Why this matters

Resource-based constrained delegation is controlled on the target object via `msDS-AllowedToActOnBehalfOfOtherIdentity`. Any principal granted Allow access in that security descriptor can obtain a Kerberos service ticket (via S4U2Self/S4U2Proxy) to impersonate any user—including a domain administrator—to the target. When the target is a domain controller, `krbtgt` account, or privileged account, RBCD enables full domain or forest compromise.

#### Remediation

1. Inspect who is permitted to delegate to each reported object before modifying it, as an unexplained entry may indicate compromise:

```powershell
Get-ADComputer <COMPUTER> -Properties PrincipalsAllowedToDelegateToAccount
Get-ADUser <USER> -Properties PrincipalsAllowedToDelegateToAccount
```

2. Clear `msDS-AllowedToActOnBehalfOfOtherIdentity` on each reported computer account (or use `Set-ADUser` for user/`krbtgt` accounts):

```powershell
Set-ADComputer <COMPUTER> -PrincipalsAllowedToDelegateToAccount $null
```

#### Scope and notes

- **Evaluated scope:** Checks computer accounts of DCs/RODCs, `krbtgt` / `krbtgt_<digits>` accounts, and privileged accounts (resolved as in ANSSI-AD-015 / [Methodology](../METHODOLOGY.md)) for at least one effective Allow ACE in `msDS-AllowedToActOnBehalfOfOtherIdentity` (empty or deny-only DACLs are ignored). Allowed principals are resolved from Users, Computers, Groups, and well-known SIDs, falling back to raw SIDs.
- **Sibling boundaries & not checked:** Does not check constrained delegation on source accounts (ANSSI-AD-008, ANSSI-AD-010), unconstrained delegation (ANSSI-AD-011), or sensitive servers not in privileged groups (such as CAs or admin servers).
- **Child-domain & forest-root limits:** Evaluates only the collected domain; domain controllers and accounts of other forest domains are not checked (a pass states this boundary). In a child domain, forest-root `Enterprise Admins` members are not known locally—run the pack against the forest root domain too (the child-domain run does not judge them, and the root-domain run does not pass when child-domain accounts are privileged only through root `Enterprise Admins`).
- **Access & evaluation caveats:** Uses the pack's LDAP fallback (ignores `Connect-Maester` credentials; see [Methodology](../METHODOLOGY.md)). An identity unable to read `msDS-AllowedToActOnBehalfOfOtherIdentity` receives no search rows without an error; the test cannot distinguish that outcome from a compliant domain and can pass (unlike the general rule in [Methodology](../METHODOLOGY.md) that unreadable required attributes cause a skip).
- **Skip / not-pass conditions:** Skips if computers/DC entries are missing, no DC is found, the LDAP search fails, privileged account resolution is incomplete while other objects have the attribute, or objects with the attribute cannot be assessed (missing `sAMAccountName` on non-DCs, unparseable descriptor bytes, or Allow ACEs potentially cancelled by an earlier group Deny ACE) when no finding is otherwise reported (fails with counts if another finding exists). Does not pass when List Object mode is enabled (`dSHeuristics` 3rd char = `1`) or the Configuration partition is not returned (absent `dSHeuristics` passes with a note; see [Methodology](../METHODOLOGY.md)).

#### References

- [ANSSI Active Directory checkpoints: Resource-based constrained delegation on privileged services](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_delegation_sourcedeleg)
- [Microsoft Learn: Kerberos constrained delegation overview](https://learn.microsoft.com/windows-server/security/kerberos/kerberos-constrained-delegation-overview)
- [Microsoft Learn: ms-DS-Allowed-To-Act-On-Behalf-Of-Other-Identity attribute](https://learn.microsoft.com/windows/win32/adschema/a-msds-allowedtoactonbehalfofotheridentity)
- [Microsoft Learn: Set-ADComputer](https://learn.microsoft.com/powershell/module/activedirectory/set-adcomputer)

<!--- Results --->

%TestResult%
