This test checks that the Allowed RODC Password Replication Group has no members.

Every read-only domain controller (RODC) lists the Allowed RODC Password Replication Group in its password replication policy by default, as the group whose passwords it may cache. The group itself is created empty. Anyone added to it can therefore have their password revealed to and stored on every RODC of the domain, including RODCs in places that have nothing to do with that person, which widens what a single stolen RODC gives away.

#### Remediation action

Empty the Allowed RODC Password Replication Group. For each RODC that needs to cache passwords, create a dedicated group that holds only the users and computers of its site, and add that group to the password replication policy of that RODC only (`Add-ADDomainControllerPasswordReplicationPolicy -AllowedList`).

Then check which accounts already have their password cached on the RODCs, and reset the passwords of accounts that should not have been there.

#### How the test works

Maester does not collect the members of groups, so the pack reads them itself with read-only LDAP
searches under the domain naming context:

- `(&(objectClass=group)(objectSid=<domain SID>-571))`, with the SID written as bytes: the group and
  its `member` values, read to the end when the directory returns them in ranges. The group is
  found by its SID, the SID of the domain that Maester collected followed by 571, so the test works
  whatever the language of the domain.
- `(memberOf=<distinguished name of the group>)`: the `objectSid` of each member held in the
  domain, shown in the result.

The members are the `member` values of the group and every object the second search returns.
Active Directory returns an attribute the identity cannot read as if it did not exist (MS-ADTS
3.1.1.4.3). The second search reads `memberOf` on each member, so it still finds the members held
in the domain when only the `member` attribute of the group is hidden. Both attributes belong to
the Membership property set, though, and a deny on that set hides both: an identity that cannot
read group membership sees the group empty. The result names the identity that read.

The test fails when the group has at least one direct member, whether or not its SID could be read.
A member that is only nested through another group still counts: the nested group itself is a
member. The test does not read which passwords are already cached on the RODCs.

The searches use the same domain controller and the same TLS mode as Maester's connection, and
bind with no credential, as the identity that runs Maester. The result names that identity. When
Maester was given a credential, the pack cannot use it: it reads as the identity that runs Maester,
whose read access can differ, and the result says so.

The test does not pass on data it could not read: it is skipped and gives the reason when the
domain or its SID was not read, when a search fails, or when the group is not found (every domain
prepared for RODCs holds it, so its absence points to missing read access).

Limit: the group has no member by default (Microsoft, Active Directory security groups), so a group
that shows no member passes. An identity that cannot read group membership sees it empty, and the
result names that identity. When only the `member` attribute of the group is hidden, members held
in the domain are still found by the second search, and the test fails and says that the group does
not list every member. A member of another domain of the forest is then missed: when it is the only
one, the test passes. Run Maester as an identity that can read group membership.

Each row of the result table starts with the domain that holds the object, read from its distinguished name.

#### Related links

- [ANSSI Active Directory checkpoints: Dangerous configuration of replication groups for RODCs (allow)](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_rodc_allowed_group)
- [Microsoft: Active Directory security groups, Allowed RODC Password Replication Group](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-groups#allowed-rodc-password-replication)
- [Microsoft: Add-ADDomainControllerPasswordReplicationPolicy](https://learn.microsoft.com/powershell/module/activedirectory/add-addomaincontrollerpasswordreplicationpolicy)

<!--- Results --->

%TestResult%
