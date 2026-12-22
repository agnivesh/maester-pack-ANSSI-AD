Checks that no privileged group in the domain contains a member from outside the Active Directory forest. ANSSI lists this checkpoint as a warning (grade 1).

#### Why this matters

`AdminSDHolder` protects only members of privileged groups that reside in the same forest. An external account or foreign security principal added across a forest or external trust does not receive `AdminSDHolder` protection, and its security posture, password policy, and compromise status cannot be verified from this forest—creating an unmonitored lateral-movement path into privileged groups.

#### Remediation

1. Review each external member reported in the results and remove any that are not strictly required.
2. For required cross-forest access, prefer nesting the external account inside a dedicated local or domain group rather than placing it directly in a privileged group, and audit the account's security in its home forest (for example, using ORADAD or the ANSSI checklist).

#### Scope and notes

- **SID-based origin check:** Inspects members of ANSSI privileged groups and nested groups that are foreign security principals, objects from other domains, or objects not returned by Maester, using extended-DN SIDs on `member` and forest domain SIDs from Configuration `crossRef` objects (`systemFlags` bit 2):
  - A domain SID (`S-1-5-21-...`) not belonging to the forest is a finding (fails).
  - A SID from another domain in the same forest is not a finding (counted only; `MP.ANSSI.078` evaluates intra-forest cross-domain members). Child domains hold the forest root's `Enterprise Admins` in `Administrators` by default, which is not a finding and whose members are not checked from the child domain.
  - Unreturned same-domain objects (e.g., hidden-class groups), missing SIDs, well-known SIDs (such as `S-1-5-11`), or unreadable `crossRef` objects cannot be settled: they do not count as a pass (check skips if no foreign member is found, or fails with the unresolved count).
- **Incomplete read and visibility:** Uses the privileged group resolution and read-only LDAP queries described in [Methodology](../METHODOLOGY.md). Skips if accounts cannot be listed, or when no foreign member is found and the membership list may be incomplete (missing default privileged group, empty `Administrators`/`Domain Admins`, unfollowed member, or List Object mode); a found foreign member still fails the test. `Schema Admins`, `Enterprise Admins`, and other normally empty groups are treated as empty when `Administrators` and `Domain Admins` have members, so a restriction hiding their members in both `member` and `memberOf` reads goes unnoticed.
- **Limits and lab note:** Does not expand foreign groups or evaluate foreign accounts' security. A default Windows Server 2022 or 2025 domain has no external privileged members and passes (inferred, not yet confirmed in a lab).

#### References

- [ANSSI Active Directory checkpoints: Privileged groups having an external object as member](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#warning_privileged_members_foreign)
- [Microsoft Learn: Appendix C, protected accounts and groups in Active Directory](https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)
- [Microsoft Learn: Crossref object, systemFlags](https://learn.microsoft.com/windows/win32/adschema/a-systemflags)
- [Microsoft Learn: Active Directory security groups, group scope](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-groups#group-scope)
- [Microsoft Learn: Foreign security principals](https://learn.microsoft.com/previous-versions/windows/it-pro/windows-server-2003/cc786476(v=ws.10))

<!--- Results --->

%TestResult%
