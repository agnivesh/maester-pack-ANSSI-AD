This test checks that only privileged principals own or can link Group Policy Objects (GPOs) to organizational units (OUs) containing privileged accounts or to Active Directory sites containing domain controllers.

#### Why this matters

Any GPO linked to an OU or site applies to the users and computers inside it. An attacker who can modify `gPLink` on an OU holding administrators—or on a site holding a domain controller—can link a malicious GPO to execute arbitrary code on domain controllers or in administrator sessions without needing any permissions on the accounts themselves.

#### Remediation

1. Open the **Group Policy Management Console (`gpmc.msc`)**, select each flagged OU or site, and open the **Delegation** tab (or use `dsacls`).
2. Remove unexpected **Link GPOs** (`WriteProperty` on `gPLink`) or ownership/write permissions for non-privileged principals, or restore default `Organizational-Unit` / `Site` permissions.
3. Move privileged accounts and groups into dedicated Tier 0 OUs outside the reach of helpdesk or server-admin delegations.

#### Scope and notes

- **Severity:** **High** (ANSSI level 2 only). All confirmed findings are reported as High.
- **Evaluation details:** Evaluates GPO-linking rights (`gPLink` and general write/ownership) on OUs above any privileged account up to the domain root, and on sites hosting domain controllers. Other OU delegations (such as creating user accounts or resetting passwords) do not allow GPO linking and are not reported here. Default `Organizational-Unit` and `Site` permissions produce no findings.
- **Not checked:** Attribute-specific `WriteProperty` grants on `gPOptions` alone, non-OU containers such as `CN=Users` (which cannot link GPOs), the domain root itself (`MP.ANSSI.027`), and sites of administrator workstations.
- **Skipped / not-pass conditions:** Skips unconditionally if no domain controllers are returned or if required directory data/searches fail. Does not pass when List Object mode is enabled or cannot be determined (Configuration partition missing) or when a privileged member hides its `objectClass`—skipped only when nothing is found, and still **fails** when a dangerous right is found. A site DC entry without a computer account is marked not assessed and named in the result (preventing a pass without hiding confirmed findings).
- **Multi-domain caveat:** In a child domain, `Administrators` includes forest-root `Enterprise Admins` (`<root-SID>-519`), whose members are not stored on child DCs; run the pack against the forest root domain too (and note that the root run cannot follow child-domain members).
- **Shared mechanics:** Privileged principal resolution, List Object mode, read-only LDAP fallback, and Exchange group notes are documented in [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Dangerous ACLs expose privileged object containers](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_permissions_gpo_container_priv)
- [Microsoft: Organizational-Unit class, default security descriptor](https://learn.microsoft.com/windows/win32/adschema/c-organizationalunit)
- [Microsoft: Site class, default security descriptor](https://learn.microsoft.com/windows/win32/adschema/c-site)
- [Microsoft: MS-ADTS, Checking Object Visibility](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/4a7705f7-c61e-4020-86a7-41a44fb233e5)
- [Microsoft: Split permissions in Exchange Server](https://learn.microsoft.com/exchange/permissions/split-permissions/split-permissions)

<!--- Results --->

%TestResult%
