This test checks that only privileged principals own or hold dangerous permissions on the roots of Active Directory partitions (domain, Configuration, Schema, `DomainDnsZones`, and `ForestDnsZones`).

#### Why this matters

Every object below a naming context root inherits permissions from it. An attacker who can modify the domain root's DACL, link GPOs at the domain root, reset passwords, or hold `DS-Replication-Get-Changes` and `DS-Replication-Get-Changes-All` can perform a **DCSync** attack to extract password hashes for every account in the domain (including `krbtgt`) and take over the forest.

#### Remediation

1. Restore default permissions on any flagged partition root using **ADSI Edit**, `ldp.exe`, or `dsacls`. ANSSI strongly advises against customizing partition root ACLs.
2. **Exchange Server:** Install the latest Exchange Cumulative Updates to remove the worst entries granted to `Exchange Windows Permissions` and `Exchange Trusted Subsystem`, and consider Active Directory split permissions (see [Methodology](../METHODOLOGY.md#exchange-default-shared-permissions-note)).
3. **Microsoft Entra Connect (`MSOL_` account):** When Password Hash Synchronization is enabled, the connector account requires `Replicating Directory Changes` and `Replicating Directory Changes All` on the domain root, making it Tier 0 equivalent. Restrict its other permissions with `Set-ADSyncRestrictedPermissions` and protect both the account and the Entra Connect server as privileged assets.

#### Scope and notes

- **Severity levels:** **Critical** (ANSSI level 1) if a non-privileged principal owns a partition root or holds Full Control, WriteDACL, WriteOwner, WriteProperty (all), all extended rights, secret replication (DCSync), GPO linking, password reset, or group membership write; **High** (ANSSI level 2) for secondary rights such as creating child objects at the root.
- **Evaluation details:** Evaluates the domain root, Configuration, Schema, `DomainDnsZones`, and `ForestDnsZones` partitions. Attribute-specific rights (such as group `member`, `gPLink`, or GPO file path) are reported on a root only when inherited by descendant objects that carry those attributes; DNS partitions contain no such objects, so only general rights are evaluated there. Default `Domain-DNS`, `Configuration`, and `DMD` permissions—plus `adprep` entries for `Key Admins` and `Enterprise Key Admins`—produce no findings.
- **Not checked:** Child-only ACEs that do not apply to the root itself (covered by `MP.ANSSI.023`, `MP.ANSSI.030`, `MP.ANSSI.033`, and `MP.ANSSI.049`), custom application partitions outside the two DNS partitions, roots of other domains in the forest, and individual members of reported non-privileged groups. Callback/conditional allow ACEs are treated as always matching, conditional `Deny` ACEs never remove a right (so results can over-report), and only `Deny` ACEs for the same trustee, `Everyone`, or `Authenticated Users` are subtracted (deny entries for other groups are not).
- **Skipped / not-pass conditions:** If a DNS partition is not listed by the target DC, it is flagged as not assessed—run the test against a DC that hosts DNS. Also skips if required directory data is missing, a search fails, or objects/ACLs cannot be read.
- **Shared mechanics:** Privileged principal resolution, child-domain limits, read-only LDAP fallback, and Exchange group notes are documented in [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Dangerous ACLs expose a naming context root](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_permissions_naming_context)
- [Microsoft: Domain-DNS class, default security descriptor](https://learn.microsoft.com/windows/win32/adschema/c-domaindns)
- [Microsoft: Domain-wide updates of adprep](https://learn.microsoft.com/windows-server/identity/ad-ds/deploy/domain-wide-updates)
- [Microsoft: Configure AD DS Connector account permissions](https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-configure-ad-ds-connector-account)
- [Microsoft: Split permissions in Exchange Server](https://learn.microsoft.com/exchange/permissions/split-permissions/split-permissions)

<!--- Results --->

%TestResult%
