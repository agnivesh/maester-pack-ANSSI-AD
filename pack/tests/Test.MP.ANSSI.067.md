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
3.1.1.4.3), so a group whose `member` attribute is hidden looks empty; `memberOf` is checked on
each member instead, so a member is missed only when both are hidden from the identity.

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

Limit: the group is empty by default, so an empty result cannot prove that the membership was
readable. When both the `member` attribute of the group and the `memberOf` attribute of a member
are hidden from the identity, or when the group's `member` attribute is hidden and the member is in
another domain of the forest, the member is missed and the test can pass. Run Maester as an
identity that can read both.

Each row of the result table starts with the domain that holds the object, read from its distinguished name.

#### Related links

- [ANSSI Active Directory checkpoints: Dangerous configuration of replication groups for RODCs (allow)](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_rodc_allowed_group)
- [Microsoft: Active Directory security groups, Allowed RODC Password Replication Group](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-groups#allowed-rodc-password-replication)
- [Microsoft: Add-ADDomainControllerPasswordReplicationPolicy](https://learn.microsoft.com/powershell/module/activedirectory/add-addomaincontrollerpasswordreplicationpolicy)

<!--- Results --->

%TestResult%
