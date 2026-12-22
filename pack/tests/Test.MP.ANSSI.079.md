Checks that members of high-privilege default groups not protected by `AdminSDHolder` (`Group Policy Creator Owners` and `Hyper-V Administrators`) are also members of a protected group. ANSSI lists this checkpoint as a warning (grade 2, marked BETA).

#### Why this matters

`Group Policy Creator Owners` can create, edit, and delete GPOs, and `Hyper-V Administrators` has unrestricted control over Hyper-V hosts (including virtualized domain controllers if present). Because `AdminSDHolder` does not protect these groups or their members, anyone with write permissions on those accounts—or on the groups themselves—can abuse them to push malicious GPOs or compromise virtualized hosts without triggering `AdminSDHolder` safeguards.

#### Remediation

1. Remove any user or computer accounts from `Group Policy Creator Owners` and `Hyper-V Administrators` that do not strictly require those roles.
2. For remaining members, use dedicated OU-level GPO delegation where possible, review who has write permissions on the groups themselves, and place accounts in an `AdminSDHolder`-protected group only when they genuinely require that privilege level.

#### Scope and notes

- **Evaluated vs. excluded default groups:** Following the French ANSSI checkpoint text and Microsoft's security group documentation, this check audits `Group Policy Creator Owners` (RID `520`) and `Hyper-V Administrators` (`S-1-5-32-578`). It intentionally excludes `DnsAdmins`, `Cert Publishers`, `Cloneable Domain Controllers`, `Incoming Forest Trust Builders`, and `Storage Replica Administrators` to limit noise, as well as `Key Admins` and `Enterprise Key Admins` (which `AdminSDHolder` protects).
- **Protected-group check:** Fails if any user or computer account (enabled or disabled) is a direct, nested, or primary-group member of either group and is not a member of any Appendix C protected group (`Administrators`, `Account Operators`, `Backup Operators`, `Print Operators`, `Server Operators`, `Replicator`, `Domain Admins`, `Domain Controllers`, `Enterprise Admins`, `Schema Admins`, `Read-only Domain Controllers`, `Key Admins`, `Enterprise Key Admins`), resolved by SID.
- **Visibility rules and fail-closed safeguards (with empty-read caveats):** Uses the read-only LDAP fallback and privileged group resolution in [Methodology](../METHODOLOGY.md), plus `member`/`memberOf` queries for `Group Policy Creator Owners`, `Hyper-V Administrators`, `Replicator`, and `Read-only Domain Controllers`.
  - If `Group Policy Creator Owners` returns no members by `member` or `memberOf`, it is treated as unreadable (since it holds `Administrator` by default). `Hyper-V Administrators` and `Replicator` are empty by default and treated as empty if both reads return nothing. If permissions hide membership from both `member` and `memberOf` reads, that restriction goes unnoticed—which can miss an unprotected `Hyper-V Administrators` member or falsely report a `Group Policy Creator Owners` member as unprotected if it is protected via `Replicator`.
  - Groups whose members are discovered only via `memberOf` (when `member` is hidden) are noted in the result; for `Replicator` and `Read-only Domain Controllers`, hidden `member` lists prevent confirming protection.
  - `Hyper-V Administrators` exists from Windows Server 2012 onward; if absent, the check skips when no `Group Policy Creator Owners` finding exists, or fails on `Group Policy Creator Owners` while noting the gap.
  - When a finding exists and protected-group data is complete, unfollowed members of the default groups do not prevent a fail (the check fails and reports the unfollowed count). It skips when there is no finding and unfollowed/hidden members prevent confirming protection, or when privileged-account data is incomplete, `Replicator` or `Read-only Domain Controllers` is missing, or an LDAP search fails.
- **Lab note:** In a default Windows Server 2022 or 2025 domain, `Group Policy Creator Owners` contains only `Administrator` (in `Domain Admins`) and `Hyper-V Administrators` is empty, so the check passes (inferred, not yet confirmed in a lab).

#### References

- [ANSSI Active Directory checkpoints: Privileged group members not in a protected group](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#warning_privileged_members_builtin_notpriv)
- [Microsoft Learn: Active Directory security groups](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-groups)
- [Microsoft Learn: Appendix C, protected accounts and groups in Active Directory](https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)

<!--- Results --->

%TestResult%
