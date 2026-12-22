This test checks that only privileged principals own or hold dangerous permissions on the `CN=AdminSDHolder,CN=System` container of the domain.

#### Why this matters

`AdminSDHolder` acts as the master security template for all protected accounts and groups (`Domain Admins`, `Enterprise Admins`, `Administrator`, `krbtgt`, and others). Every 60 minutes by default, the SDProp process on the PDC Emulator copies its ACL onto those objects; anyone who can modify `AdminSDHolder` or holds a dangerous right on it gains persistent control over every protected account in the domain, even if individual account ACLs are repaired.

#### Remediation

Remove unexpected entries from `CN=AdminSDHolder,CN=System,<domain>` using **ADSI Edit** or `dsacls`, and restore its default security descriptor:

- **Exchange Server:** Install the latest Exchange Cumulative Updates to remove legacy `altSecurityIdentities` write permissions granted to `Exchange Trusted Subsystem`. See [Methodology](../METHODOLOGY.md#exchange-default-shared-permissions-note) for Exchange shared-permissions guidance.
- **Microsoft Entra Connect (`MSOL_` account):** Tighten the connector account's own permissions with `Set-ADSyncRestrictedPermissions` rather than granting it broad rights on `AdminSDHolder`.
- **Administration forest:** Delegated groups are acceptable only if their own permissions are stricter than `AdminSDHolder` and inheritance is disabled on them.

#### Scope and notes

- **Severity levels:** **Critical** (ANSSI level 1) if a non-privileged principal owns `AdminSDHolder` or holds Full Control, WriteDACL, WriteOwner, WriteProperty (all), all extended rights, password reset, group member write, or another directly abusable right; **High** (ANSSI level 2) for secondary dangerous rights such as writing `servicePrincipalName`, `altSecurityIdentities`, or `managedBy`. A passing result is reported at **Critical**.
- **Evaluation details:** Evaluates each ACE as it applies to protected users, computers, and groups (for example, `WriteProperty` on `member` counts even though `AdminSDHolder` is a container). Child-only ACEs are ignored, and earlier `Deny` ACEs (for the same principal, `Everyone`, or `Authenticated Users`) are subtracted when matching scope/inheritance. Default permissions documented in MS-ADTS 6.1.1.5.1 produce no findings.
- **Caveats & exclusions:** Protected objects themselves are checked in `MP.ANSSI.033`. Conditional ACEs (callback ACEs) are treated as always matching, and conditional `Deny` ACEs are ignored (which may over-report).
- **Skipped / not-pass conditions:** Skips if the domain, SID, users, computers, groups, or RootDSE partitions are missing, if a search fails, or if `AdminSDHolder` is missing, unreadable, or unparseable. Principals whose privilege status cannot be confirmed due to unreadable group memberships are listed separately (up to 20) and cause a skip if no other findings exist; broad well-known groups (`Everyone`, `Authenticated Users`, `Anonymous Logon`, `Domain Users`, `Domain Computers`, etc.) always fail.
- **Shared mechanics:** Privileged principal resolution, cross-domain/child-domain `memberOf` limits, read-only LDAP fallback, and Exchange group notes are documented in [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Dangerous ACLs expose the adminSDHolder object](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_permissions_adminsdholder)
- [Microsoft: MS-ADTS, AdminSDHolder Object, with its default permissions](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/9909ca0d-caf4-44b3-b089-b25aae13e601)
- [Microsoft: Configure AD DS Connector account permissions](https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-configure-ad-ds-connector-account)
- [Microsoft: Split permissions in Exchange Server](https://learn.microsoft.com/exchange/permissions/split-permissions/split-permissions)

<!--- Results --->

%TestResult%
