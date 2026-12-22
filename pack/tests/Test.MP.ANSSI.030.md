This test checks that only privileged principals own or can modify Group Policy Objects (GPOs) linked to privileged accounts, privileged groups, or domain controllers.

#### Why this matters

A GPO can deploy startup/logon scripts, scheduled tasks, software, and security policy changes to every user and computer in its scope. An attacker who can edit a GPO applied to a domain controller or an administrator account can execute arbitrary code in a privileged context and take over the domain.

#### Remediation

1. Open the **Group Policy Management Console (`gpmc.msc`)**, select each flagged GPO, and open the **Delegation** tab.
2. Remove unexpected **Edit settings** or **Edit settings, delete, modify security** permissions, and ensure the GPO owner is a privileged group (any principal in the ANSSI privileged set, such as `Domain Admins` or `Enterprise Admins`, is accepted). Using GPMC updates both the Active Directory `Group-Policy-Container` object and its SYSVOL files together, as ANSSI recommends.
3. If a delegation is intentionally required, treat every principal in that delegation (including nested group members) as Tier 0 and protect them accordingly.

#### Scope and notes

- **Severity:** **Critical** (ANSSI level 1 only). All confirmed findings are reported as Critical.
- **Evaluation details:** Resolves GPOs via `gPLink` on the domain root and OUs above privileged accounts (respecting disabled links, `Block Inheritance`, and `Enforced` links), plus sites containing domain controllers (where `Block Inheritance` does not block site links). Default `Group-Policy-Container` permissions grant Full Control to the creator, so GPOs created by non-privileged users (such as `Group Policy Creator Owners`) are flagged. The `Apply Group Policy` extended right is not a finding.
- **Not checked:** Unreadable `gPLink` attributes (which appear empty), security/WMI filtering, disabled User/Computer GPO sections, SYSVOL file permissions, and GPOs linked to sites of administrator workstations.
- **Skipped / not-pass conditions:** Does not pass if any linked GPO is deleted, cross-domain, malformed, or has a `gPLink` that cannot be read to its end (clean up orphaned GPO links), if the domain root or `Domain Controllers` OU returns no `gPLink`, if List Object mode is enabled or unreadable, if a privileged group member hides its `objectClass`, or if a site DC entry lacks a computer account.
- **Multi-domain caveat:** In a child domain, `Administrators` includes forest-root `Enterprise Admins` (`<root-SID>-519`), whose members are not stored on child DCs; run the pack against the forest root domain too. In a multi-domain forest, the forest-root run cannot follow child-domain members, so its privileged list is incomplete and cannot pass when child-domain members exist (and an account privileged only through a child-domain group does not pass there).
- **Shared mechanics:** Privileged principal resolution, List Object mode, read-only LDAP fallback, and Exchange group notes are documented in [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Dangerous ACLs expose GPOs applied to privileged group members](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_permissions_gpo_priv)
- [Microsoft: Group-Policy-Container class, default security descriptor](https://learn.microsoft.com/windows/win32/adschema/c-grouppolicycontainer)
- [Microsoft: MS-ADTS, Checking Object Visibility](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/4a7705f7-c61e-4020-86a7-41a44fb233e5)
- [Microsoft: Split permissions in Exchange Server](https://learn.microsoft.com/exchange/permissions/split-permissions/split-permissions)

<!--- Results --->

%TestResult%
