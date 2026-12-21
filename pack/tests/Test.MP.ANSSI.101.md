This test checks that only privileged principals can create or control delegated managed service accounts (dMSAs) in Active Directory.

#### Why this matters

This check is not part of the ANSSI checklist; it detects the **BadSuccessor** privilege escalation path disclosed by Akamai in May 2025. Any principal allowed to create a dMSA in an organizational unit (often granted inadvertently by "Create all child objects" help-desk delegations) can link it to an existing account via `msDS-ManagedAccountPrecededByLink` and obtain that account's rights and keys. Microsoft's August 12, 2025 update (CVE-2025-53779) requires the link to exist on both sides during migration, but writable dMSA link attributes still let an attacker abuse or stealthily persist on accounts they already control, and domain controller patch levels cannot be verified from LDAP alone.

#### Remediation

Remove the non-privileged ACEs listed in the result from the affected organizational units, containers, domain root, or dMSA objects:

1. For help-desk or application delegations in an OU, replace **Create all child objects** with explicit permissions for only the required object classes (such as `user`, `group`, or `computer`) using the **Delegation of Control Wizard** or `dsacls`.
2. Set the owner of affected containers and dMSA objects to **Domain Admins**.
3. Restrict dMSA creation and write access to `msDS-ManagedAccountPrecededByLink` and `msDS-DelegatedMSAState` to Tier 0 administrators.

#### Scope and notes

- **Schema applicability:** Checks the schema for `msDS-DelegatedManagedServiceAccount` (introduced with the Windows Server 2025 schema); if absent and the schema was fully read, the check passes as not applicable.
- **Severity (High vs. Medium):** Severity is **High** if any domain controller runs Windows Server 2025 (or if no domain controller is found, controller data is not returned, or DC operating system versions could not be read or are unrecognized), because the KDC enforces dMSA links only on Windows Server 2025 DCs. Severity is **Medium** when all DCs are confirmed to run an older OS, as the risky ACLs cannot be exploited yet but remain dormant in the directory until a 2025 DC is introduced.
- **Checked objects and rights:** Scans all possible dMSA superiors (domain root, OUs, and containers, excluding `groupPolicyContainer` objects to avoid excessive paging in large GPO environments) for `CreateAnyChild`, `CreateDmsa`, `GenericAll`, `WriteDacl`, `WriteOwner`, or non-privileged ownership, and scans existing dMSAs for `GenericAll`, `GenericWrite`/`WriteProperty` on all properties, `msDS-ManagedAccountPrecededByLink`, `msDS-DelegatedMSAState`, `WriteDacl`, `WriteOwner`, or non-privileged ownership. If either attribute's schema GUID (`msDS-ManagedAccountPrecededByLink` or `msDS-DelegatedMSAState`) is missing, write rights for that attribute are not judged and are reported as a result gap. Inherited ACEs are reported once on their origin object (with the count of inheriting child objects) when the origin is among the scanned objects, and otherwise retained where found. Default Windows Server 2025 ACL behavior is inferred from Microsoft's default descriptors and has not yet been confirmed in a lab.
- **Methodology:** Privileged principal resolution (including Exchange shared-permissions groups on the domain root), read-only LDAP collection (including the `Connect-Maester` credential caveat), List Object mode (`dSHeuristics`), and hidden-class detection are documented in [Methodology](../METHODOLOGY.md).

#### References

- [Akamai: BadSuccessor — Abusing dMSA to escalate privileges in Active Directory](https://www.akamai.com/blog/security-research/abusing-dmsa-for-privilege-escalation-in-active-directory)
- [Akamai: BadSuccessor is dead, long live BadSuccessor(?)](https://www.akamai.com/blog/security-research/badsuccessor-is-dead-analyzing-badsuccessor-patch)
- [Microsoft: CVE-2025-53779 — Windows Kerberos elevation of privilege vulnerability](https://msrc.microsoft.com/update-guide/vulnerability/cve-2025-53779)
- [Microsoft: Delegated managed service accounts overview](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/delegated-managed-service-accounts/delegated-managed-service-accounts-overview)
- [Microsoft: ms-DS-Managed-Service-Account class](https://learn.microsoft.com/windows/win32/adschema/c-msds-managedserviceaccount)

<!--- Results --->

%TestResult%
