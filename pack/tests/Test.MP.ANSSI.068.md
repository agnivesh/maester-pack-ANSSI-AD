This test checks that the Denied RODC Password Replication Group still contains the privileged accounts and groups ANSSI requires.

Every read-only domain controller (RODC) has the Denied RODC Password Replication Group in its never-reveal list, so no RODC will cache the password of anyone in that group. Windows fills it with the groups and accounts whose secrets must never leave the writable domain controllers. Removing one of them quietly lets RODCs cache those passwords, which defeats much of the point of having RODCs.

#### Remediation action

ANSSI requires these direct members of the group (the SID of the domain followed by the RID):

- Domain Controllers (516);
- Read-only Domain Controllers (521);
- Group Policy Creator Owners (520);
- Domain Admins (512);
- Cert Publishers (517);
- Enterprise Admins (519);
- Schema Admins (518);
- the krbtgt account (502).

Add the missing members back. Then check which accounts already have their password cached on the RODCs, and reset the password of any privileged account found there.

#### How the test works

Maester does not collect the members of groups, so the pack reads them itself with two read-only
LDAP searches under the domain naming context:

- `(&(objectClass=group)(objectSid=<domain SID>-572))`, with the SID written as bytes: the group
  and its `member` values, read to the end when the directory returns them in ranges. The group is
  found by its SID, the SID of the domain that Maester collected followed by 572, so the test works
  whatever the language of the domain.
- `(memberOf=<distinguished name of the group>)`: the `objectSid` of each member held in the
  domain.

The members are the `member` values of the group and every object the second search returns.
Active Directory returns an attribute the identity cannot read as if it did not exist (MS-ADTS
3.1.1.4.3). The second search reads `memberOf` on each member, so it still finds the members held
in the domain when only the `member` attribute of the group is hidden. Both attributes belong to
the Membership property set, though, and a deny on that set hides both: an identity that cannot
read group membership sees the group empty. The result names the identity that read.

The test fails when the SID of a required member is not among the SIDs of the direct members. A
member is judged by its SID, not by its name: a group of another domain with the same name does
not count. A required member that is only present through another group is reported as missing.
Additional members are fine.

Schema Admins and Enterprise Admins exist only in the forest root domain, so in any other domain the
test requires those of the root, by the SID of the root followed by 518 and 519. That SID comes from
the trust with the root that Maester collected, or, when there is none, as in a domain deeper in
the forest, from the `nCName` of the cross-reference of the root in the configuration partition. A
search in the domain does not find the members of other domains, so when the group has any, the
pack reads its `member` attribute again with the LDAP control for extended names
(1.2.840.113556.1.4.529), which returns the SID with each name.

The searches use the same domain controller and the same TLS mode as Maester's connection, and
bind with no credential, as the identity that runs Maester. The result names that identity. When
Maester was given a credential, the pack cannot use it: it reads as the identity that runs Maester,
whose read access can differ, and the result says so.

The test does not pass on data it could not read:

- If the domain, its SID or the RootDSE was not read, a search fails, or the group is not found
  (every domain prepared for RODCs holds it, so its absence points to missing read access), the
  test is skipped and gives the reason.
- A member held in the domain that the second search did not return has no SID to judge, for
  example when the identity cannot read it. Each such member could be one of the required members
  that seem missing. When there are at least as many of them as missing members, the test is
  skipped and names the missing members; when more members are missing, at least one is missing
  for certain, and the test fails. It then says how many are missing at least (the members not
  found less the members whose SID was not read), lists every member not found, which may include
  some whose SID could not be read, and gives the number of those.
- In a domain other than the forest root, a member of another domain can come back without its SID,
  or the second read of `member` can fail. Each such member could be Schema Admins or Enterprise
  Admins of the root, and only these two: they are counted in the same way, apart from the members
  held in the domain.
- When the SID of the forest root domain is not known, Schema Admins and Enterprise Admins are not
  checked. The test then does not pass, and gives the reason. It still fails when a default member
  of the domain itself is missing for certain: the member cannot be among those whose SID was not
  read, and the second search found no member that the group did not list.
- A group that shows no member is either empty or hidden from the identity. Only then, the test
  reads the members of the built-in Users group (S-1-5-32-545) in the same way, as the same
  identity. Users has members by default, is in CN=Builtin and is not protected by AdminSDHolder
  (Microsoft, Active Directory security groups), so the ordinary permissions apply to it. When its
  `member` attribute lists its members, the identity can read group membership: the group is
  accepted as empty, the test fails with every required member missing, and the result says so.
  When Users shows no member, is not found or cannot be read, the test is skipped and names the
  identity. It is skipped too when the second search finds a member of Users that its `member`
  attribute does not list: that attribute is then hidden from the identity, at least in part.
- Limit: a read restriction on the Denied RODC Password Replication Group alone, and not on Users,
  is not noticed: the group is then taken for empty and the test fails. This group is in CN=Users
  by default, a different container from CN=Builtin, where the Users group used for the check is,
  so a restriction inherited from CN=Users is not noticed either.
- When the second search finds a member that the `member` attribute of the group did not list, the
  identity does not see the whole list, and a required member that seems missing may be hidden.
  The test is then skipped and names the required members that were not found. It passes when all
  of them were found.
- A required member hidden from the identity in both the group's `member` attribute and its own
  `memberOf` attribute, when nothing else shows that the list is incomplete, is reported missing:
  the test fails, it never passes on it.

#### Related links

- [ANSSI Active Directory checkpoints: Dangerous configuration of replication groups for RODCs (denied)](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_rodc_denied_group)
- [Microsoft: Active Directory security groups, Denied RODC Password Replication](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-groups#denied-rodc-password-replication)
- [Microsoft: Review the removal of the default members from the Denied RODC Password Replication Group](https://learn.microsoft.com/services-hub/health/remediation-steps-ad/review-the-removal-of-default-members-from-the-denied-rodc-password-replication-group)

<!--- Results --->

%TestResult%
