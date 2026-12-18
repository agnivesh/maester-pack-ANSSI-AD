This test checks that the members of default groups with wide privileges, which adminSDHolder does not protect, are members of a protected group.

Some default groups give wide authority although adminSDHolder does not protect them. Their members, and the groups themselves, can be changed by anyone who has the right to edit them, which makes these groups a way to gain or keep privileges. ANSSI lists this point as a warning (grade 2, marked BETA by ANSSI), not as a vulnerability. ANSSI does not name the groups, and the English text of this checkpoint repeats the one of the previous warning by mistake. This test follows the French text, which speaks of default groups with important privileges that are not protected, and takes the groups from Microsoft's documentation.

#### Remediation action

Remove from these groups the accounts that do not need them. For the others, put the account in a group that adminSDHolder protects only when it needs that group, or give the right they need through a delegation on a dedicated organizational unit, and review who can change the group.

#### How the test works

The groups come from Microsoft's page "Active Directory security groups", which tells for each default group whether adminSDHolder protects it. The test keeps two groups that are not protected and whose description gives wide authority:

- Group Policy Creator Owners (RID 520): "authorized to create, edit, and delete Group Policy Objects in the domain". Its only default member is the built-in Administrator.
- Hyper-V Administrators (S-1-5-32-578): "complete and unrestricted access to all the features in Hyper-V". The page says that on a domain controller it should be empty. The group exists from Windows Server 2012; when it is not among the groups, the result says so.

Groups that Microsoft marks as not protected but that the test leaves out on purpose, to keep the list short: DnsAdmins (the description gives access to DNS information only), Cert Publishers, Cloneable Domain Controllers, Incoming Forest Trust Builders and Storage Replica Administrators. Key Admins and Enterprise Key Admins, which ANSSI counts as privileged, are protected by adminSDHolder, according to the page "Appendix C: Protected Accounts and Groups in Active Directory", so they are not part of this test.

The test fails when a user or computer account, enabled or disabled, is a member of one of the two groups, directly, through nested groups or through its primary group, and is not reached by any protected group. The protected groups are those of Appendix C: Administrators, Account Operators, Backup Operators, Print Operators, Server Operators, Replicator, Domain Admins, Domain Controllers, Enterprise Admins, Schema Admins, Read-only Domain Controllers, Key Admins and Enterprise Key Admins. The groups are found by SID, never by name, and nested groups are followed.

What it does not assess, and how it fails closed:

- A member that cannot be followed (an object of another domain, a group whose members were not read) cannot be assessed. The test fails with their number when it finds another account, and is skipped otherwise.
- An account that looks unprotected may be protected by a part of the protected groups that was not read. When the list of privileged accounts may be incomplete (the conditions of ANSSI-AD-063), or Replicator or Read-only Domain Controllers was not returned, the test does not fail: it is skipped and names the accounts.
- The privileged-account read walks the privileged groups by `memberOf` as well as by `member`. These four groups are outside that walk, so the test reads them the same way itself, with the groups nested in them: Group Policy Creator Owners, Hyper-V Administrators, Replicator and Read-only Domain Controllers (the last two only protect accounts). A member that only `memberOf` shows is judged. Such a group may hide others, so the test does not pass on it; a finding in a default group still fails, and when the hiding group is Replicator or Read-only Domain Controllers, which may protect the account, the finding is not reported and the test is skipped. This read changes nothing for the other checks of the run. If a search fails, the test is skipped and the result names the identity and the error.
- Group Policy Creator Owners always holds the built-in Administrator by default, so a copy that shows no member by `member` or by `memberOf` is taken as unreadable. Hyper-V Administrators and Replicator are empty by default and are taken as empty when they show nothing both ways: a restriction on that one group would go unnoticed.
- Hyper-V Administrators exists from Windows Server 2012. When it is not among the groups, its members were not assessed: the test is skipped, with that reason, when there is no finding, and a finding in Group Policy Creator Owners still fails and names the gap. A domain that never had a Windows Server 2012 domain controller is therefore skipped.
- The accounts come from the privileged-account read of ANSSI-AD-063, as the identity that runs Maester, which the result names. Members of other domains are not followed.

A default Windows Server 2022 or 2025 domain: the only member of Group Policy Creator Owners is the built-in Administrator, which is in Domain Admins, and Hyper-V Administrators is empty, so the test passes. This is inferred and not yet confirmed in a lab.

#### Related links

- [ANSSI Active Directory checkpoints: Privileged group members not in a protected group](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#warning_privileged_members_builtin_notpriv)
- [Microsoft: Active Directory security groups](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-groups)
- [Microsoft: Appendix C, protected accounts and groups in Active Directory](https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)

<!--- Results --->

%TestResult%
