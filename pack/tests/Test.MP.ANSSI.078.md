This test looks for members of the privileged groups that belong to another domain of the forest, because the protection of adminSDHolder reaches them only from their own domain.

The adminSDHolder mechanism protects the members of a protected group that belong to the domain of the group. A user of a child domain who is a member of Administrators of the root domain (a domain local group, which can hold users of other domains) is protected only when that user is also in a protected group of the child domain. ANSSI lists this point as a warning (grade 2, marked BETA by ANSSI), not as a vulnerability.

#### Remediation action

For each member in the result, make sure it is a member of a protected group in its own domain (for example Domain Admins of that domain), or remove it from the privileged group. Run this test and the checks of ANSSI on that domain too.

#### How the test works

The test reads the members of the privileged groups, and of the groups nested in them, that are not objects of this domain, with the SID of each one, and places each by SID in the same way as ANSSI-AD-077: the SID of another domain of the forest is read from the cross-references of the configuration partition. A member whose domain SID is that of another domain of the forest is a member to judge.

What it assesses, and what it cannot:

- ANSSI filters out the members that are in a protected group of their own domain. A domain controller holds only its own domain, so from here the protected groups of the other domain cannot be read, and the test cannot tell the protected members from the others. It does not guess: it does not pass and does not fail them. It is skipped and names the members, up to five, and gives their number.
- The test passes only when no privileged group has a member from another domain of the forest, and no member has an origin that cannot be settled (no SID, a SID that is not a domain SID, or a domain SID while the cross-references could not be read).
- A member that has the SID of this domain but was not among the objects Maester returned may be a group whose members were never walked, so it is counted as not followed and the test is not passed on it.
- A member from outside the forest is not judged here: ANSSI-AD-077 reports it.
- In a child domain, the Administrators group holds the Enterprise Admins group of the forest root by default. The test recognizes it by its SID (the SID of the forest root followed by 519), never by its name, and leaves it out as a default. Its own members cannot be read from the child domain, and the result says that the pack must be run against the root domain too.
- The privileged groups, the nested groups and the identity that reads them are the same as in ANSSI-AD-063; the result names that identity. The test is skipped when the accounts cannot be listed, and when the list of members may be incomplete.

A default Windows Server 2022 or 2025 domain has no such member, so the test passes. This is inferred and not yet confirmed in a lab.

#### Related links

- [ANSSI Active Directory checkpoints: Privileged group members not protected by the adminSDHolder mechanism](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#warning_privileged_members_no_adminsdholder)
- [Microsoft: Appendix C, protected accounts and groups in Active Directory](https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)

<!--- Results --->

%TestResult%
