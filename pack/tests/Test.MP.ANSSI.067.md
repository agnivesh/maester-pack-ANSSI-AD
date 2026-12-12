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

The test does not pass on data it could not read:

- If the domain or its SID was not read, a search fails, or the group is not found (every domain
  prepared for RODCs holds it, so its absence points to missing read access), the test is skipped
  and gives the reason.
- The group has no member by default (Microsoft, Active Directory security groups), so a group that
  shows no member is expected, but it can also be hidden from the identity. Only then, the test
  reads the members of the built-in Users group (S-1-5-32-545) in the same way, as the same
  identity. Users has members by default, is in CN=Builtin and is not protected by AdminSDHolder
  (same page), so the ordinary permissions apply to it. When its `member` attribute lists its
  members, the identity can read group membership: the group is accepted as empty, the test passes,
  and the result says so. When Users shows no member, is not found or cannot be read, the test is
  skipped and names the identity. It is skipped too when the second search finds a member of Users
  that its `member` attribute does not list: that attribute is then hidden from the identity, at
  least in part.
- Limit: a read restriction on the Allowed RODC Password Replication Group alone, and not on Users,
  is not noticed: the group is then taken for empty and the test passes. This group is in CN=Users
  by default, a different container from CN=Builtin, where the Users group used for the check is,
  so a restriction inherited from CN=Users is not noticed either.
- When only the `member` attribute of the group is hidden, members held in the domain are still
  found by the second search: the test fails and says that the group does not list every member. A
  member of another domain of the forest is then missed: when it is the only one, the group shows
  no member. Run Maester as an identity that can read group membership.

Each row of the result table starts with the domain that holds the object, read from its distinguished name.

#### Related links

- [ANSSI Active Directory checkpoints: Dangerous configuration of replication groups for RODCs (allow)](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_rodc_allowed_group)
- [Microsoft: Active Directory security groups, Allowed RODC Password Replication Group](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-groups#allowed-rodc-password-replication)
- [Microsoft: Add-ADDomainControllerPasswordReplicationPolicy](https://learn.microsoft.com/powershell/module/activedirectory/add-addomaincontrollerpasswordreplicationpolicy)

<!--- Results --->

%TestResult%
