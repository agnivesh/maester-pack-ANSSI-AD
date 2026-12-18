This test checks that no privileged group has a member from outside the forest.

The protection of the adminSDHolder mechanism applies only to the members of a protected group that belong to the forest. A member from another forest, reached through a trust, is not protected, and the security of that account cannot be judged from this forest. ANSSI lists this point as a warning (grade 1), not as a vulnerability.

#### Remediation action

Review each member in the result. Remove the ones that are not needed, and for the others check the security of the account in its own forest, for example with an ORADAD or ANSSI checklist run there. Prefer a group of this forest that holds the external account over a direct membership.

#### How the test works

The test reads the members of the privileged groups, and of the groups nested in them, that are not objects of this domain: a foreign security principal, an object of another domain, or an object Maester did not return. It reads the SID of each one with the extended names of the `member` attribute, and the SIDs of the domains of the forest from the `crossRef` objects of the configuration partition (`systemFlags` with bit 2). It decides by SID and never by name:

- A domain SID (`S-1-5-21-...`) that is not the SID of a domain of the forest: from outside the forest. The test fails.
- The SID of another domain of the same forest: not from outside. A global or universal group of another domain of the forest can only hold members of its own forest, and a domain local group of another domain cannot be a member of a group here (Microsoft, group scope), so the members of such a group cannot come from outside the forest through it. The result counts these members and does not judge them. ANSSI-AD-078 looks at them.
- The SID of the scanned domain, for an object Maester did not return: its origin is the domain, but it may be a group that Maester did not return (for example one that hides its class), whose members were never walked. It stays among the members that could not be followed, so the test does not pass on it; it is skipped, or fails with their number when a foreign member is found.
- No SID, a SID that is not a domain SID (for example a well-known SID such as `S-1-5-11`), or a domain SID of another domain while the cross-references could not be read: the origin cannot be settled. The member is not counted as a pass. The test fails with their number when it finds a foreign member, and is skipped otherwise.

The privileged groups, the nested groups and the identity that reads them are the same as in ANSSI-AD-063; the result names that identity. The test is skipped when the accounts cannot be listed, and when it finds nothing but the list of members may be incomplete: a privileged group that the domain always holds is missing, Administrators or Domain Admins was returned without members (Windows never leaves them empty, so the identity probably cannot read them), a member could not be followed, or List Object mode may hide objects. Other groups returned without members are not a reason to skip: Schema Admins and Enterprise Admins are taken as empty when Administrators and Domain Admins show members, as ANSSI asks them to be empty, and the other privileged groups and the nested groups are taken as empty. The result names them, and a restriction that hides the members of one of them in both reads goes unnoticed. The Enterprise Admins group of the forest root, which a child domain holds in Administrators by default, is a member of the forest and is not a finding. Its own members are not checked from the child domain.

The test does not follow the members of a foreign group, and does not judge the security of the foreign accounts.

A default Windows Server 2022 or 2025 domain has no member from outside the forest in its privileged groups, so the test passes. This is inferred and not yet confirmed in a lab.

#### Related links

- [ANSSI Active Directory checkpoints: Privileged groups having an external object as member](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#warning_privileged_members_foreign)
- [Microsoft: Appendix C, protected accounts and groups in Active Directory](https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)
- [Microsoft: Crossref object, systemFlags](https://learn.microsoft.com/windows/win32/adschema/a-systemflags)
- [Microsoft: Active Directory security groups, group scope](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-groups#group-scope)
- [Microsoft: Foreign security principals](https://learn.microsoft.com/previous-versions/windows/it-pro/windows-server-2003/cc786476(v=ws.10))

<!--- Results --->

%TestResult%
