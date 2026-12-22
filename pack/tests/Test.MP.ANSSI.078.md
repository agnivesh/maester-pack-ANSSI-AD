Checks whether privileged groups contain members from another domain in the same forest, because `AdminSDHolder` protects those accounts only from their own domain. ANSSI lists this checkpoint as a warning (grade 2, marked BETA).

#### Why this matters

`AdminSDHolder` (via SDProp) only enforces protected ACLs on accounts that belong to the same domain as the protected group. If a user from a child domain is added to a domain local privileged group in another domain (such as `Administrators` in the forest root) without also belonging to a protected group in their own domain, their own account ACLs remain unprotected and can be modified by lower-privileged principals in their home domain for privilege escalation.

#### Remediation

1. For each cross-domain member reported, verify that the account is also a member of a protected group in its own domain (such as `Domain Admins` there), or remove it from the privileged group.
2. Run the pack against the member's home domain as well to verify its `AdminSDHolder` protection and overall ANSSI compliance.

#### Scope and notes

- **Why this check skips instead of failing:** A domain controller holds only its own domain partition, so this check cannot read the protected groups of another domain in the forest to determine whether the cross-domain member is already protected there. Rather than guessing, it **skips** and lists up to five such members along with the total count.
- **Pass condition:** Passes only when no privileged group contains a member from another domain in the forest and no member has an unresolved origin (missing SID, non-domain SID, unreturned same-domain object, or unreadable `crossRef` objects).
- **Sibling check and child-domain default:** Members from outside the forest are reported by `MP.ANSSI.077`. In a child domain, `Administrators` includes the forest root's `Enterprise Admins` (`<root-SID>-519`) by default; this group is excluded by SID as a standard default, and its members must be audited by running the pack against the forest root domain.
- **Methodology and lab note:** Uses the privileged group resolution, read-only LDAP queries, and List Object / incomplete-read safeguards described in [Methodology](../METHODOLOGY.md). A default Windows Server 2022 or 2025 domain passes (inferred, not yet confirmed in a lab).

#### References

- [ANSSI Active Directory checkpoints: Privileged group members not protected by the adminSDHolder mechanism](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#warning_privileged_members_no_adminsdholder)
- [Microsoft Learn: Appendix C, protected accounts and groups in Active Directory](https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)

<!--- Results --->

%TestResult%
