This test checks that the built-in group Pre-Windows 2000 Compatible Access does not include the Anonymous Logon identity.

The Pre-Windows 2000 compatibility mechanism keeps Windows NT 4.0 domains supported. It is enabled by adding the Anonymous Logon identity (S-1-5-7) to the Pre-Windows 2000 Compatible Access group (S-1-5-32-554). This membership allows anonymous access to some of the content of Active Directory on the domain controllers, which lets an unauthenticated attacker enumerate directory information.

#### Remediation action

The group served backward compatibility for systems older than Windows 2000, in practice Windows NT 4.0. ANSSI recommends that it only include Authenticated Users (S-1-5-11), which is the default when the domain was set up in the Windows 2000-only permissions mode.

Remove Anonymous Logon from the group, for example with `net localgroup "Pre-Windows 2000 Compatible Access" "Anonymous Logon" /delete` on a domain controller, or with Active Directory Users and Computers. Before the change, check that no Windows NT 4.0 system or application still relies on anonymous access to the directory. The change is easily reversible.

#### How the test works

Maester does not collect the members of groups, so the pack reads them itself with two read-only
LDAP searches under the domain naming context:

- `(&(objectClass=group)(objectSid=S-1-5-32-554))`, with the SID written as bytes: the group and
  its `member` values, read to the end when the directory returns them in ranges. The group is
  found by its well-known SID, so the test works whatever the language of the domain.
- `(memberOf=<distinguished name of the group>)`: the `objectSid` of each member held in the
  domain, including the foreign security principals that stand for Anonymous Logon, Everyone and
  Authenticated Users.

The members are the `member` values of the group and every object the second search returns.
Active Directory returns an attribute the identity cannot read as if it did not exist (MS-ADTS
3.1.1.4.3). The second search reads `memberOf` on each member, so it still finds the members held
in the domain when only the `member` attribute of the group is hidden. Both attributes belong to
the Membership property set, though, and a deny on that set hides both: an identity that cannot
read group membership sees the group empty. The result names the identity that read.

The test fails when a direct member has the SID S-1-5-7. A member is judged by the SID the
directory holds for it, not by its name.

The searches use the same domain controller and the same TLS mode as Maester's connection, and
bind with no credential, as the identity that runs Maester. The result names that identity. When
Maester was given a credential, the pack cannot use it: it reads as the identity that runs Maester,
whose read access can differ, and the result says so.

Direct and nested members are evaluated: the members of a group nested in this one are expanded in
turn, until every reachable security group has been read. Only security-enabled groups confer
access (Microsoft, "Group Objects": a distribution group "cannot provide any access privileges"),
so a nested group whose `groupType` shows it is a distribution group is not expanded. A nested
group that could not be read, shows no member, or has no readable `groupType` leaves the nested
read incomplete: the test is then skipped when it found no Anonymous Logon member, and fails when
it found one anyway. Other members of the group, such as Everyone, are reported by ANSSI-AD-056.

The test does not pass on data it could not read:

- If a search fails, or the group is not found (every domain holds it, so its absence points to
  missing read access), the test is skipped and gives the error or the reason.
- A member held in the domain that the second search did not return has no SID to judge, for
  example when the identity cannot read it. When the test finds no Anonymous Logon member but such
  members exist, it is skipped and gives their number. When it finds one anyway, it fails and gives
  their number in the result. A member of another domain of the forest cannot be Anonymous Logon,
  whose foreign security principal is always held in the domain of the group, so it does not block
  the verdict.
- A group that shows no member is either empty or hidden from the identity. Only then, the test
  reads the members of the built-in Users group (S-1-5-32-545) in the same way, as the same
  identity. Users has members by default, is in CN=Builtin like this group and is not protected by
  AdminSDHolder (Microsoft, Active Directory security groups), so the ordinary permissions apply to
  it. When its `member` attribute lists its members, the identity can read group membership: the
  group is accepted as empty, the test passes, and the result says so. When Users shows no member,
  is not found or cannot be read, the test is skipped and names the identity. It is skipped too
  when the second search finds a member of Users that its `member` attribute does not list: that
  attribute is then hidden from the identity, at least in part. An empty group is a normal state:
  Microsoft says that this group should have no members when no Windows NT 4.0 or older system is
  in the domain and all components are updated to be Active Directory aware.
- Limit: a read restriction on the Pre-Windows 2000 Compatible Access group alone, and not on
  Users, is not noticed: the group is then taken for empty and the test passes.
- When the second search finds a member that the `member` attribute of the group did not list, the
  identity does not see the whole list, and other members may be missing. When the test finds no
  Anonymous Logon member, it is skipped and gives the number of those members. When it finds one
  anyway, it fails and gives their number in the result. Run Maester as an identity that can read
  group membership.

Each row of the result table starts with the domain that holds the object, read from its distinguished name.

#### Related links

- [ANSSI Active Directory checkpoints: The "Pre-Windows 2000 Compatible Access" group includes "Anonymous"](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_compatible_2000_anonymous)
- [Microsoft: Active Directory security groups, Pre-Windows 2000 Compatible Access](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-groups#default-security-groups)
- [Microsoft: Well-known SIDs](https://learn.microsoft.com/windows/win32/secauthz/well-known-sids)
- [Microsoft: Requirements for Network Management Functions on Active Directory Domain Controllers](https://learn.microsoft.com/windows/win32/netmgmt/requirements-for-network-management-functions-on-active-directory-domain-controllers)

<!--- Results --->

%TestResult%
