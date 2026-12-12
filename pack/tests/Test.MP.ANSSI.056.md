This test checks that the built-in group Pre-Windows 2000 Compatible Access has no member other than Authenticated Users.

The group served backward compatibility for systems older than Windows 2000, in practice Windows NT 4.0. Members of the group other than the default ones are granted access to some RPC calls. Depending on a system parameter, Everyone can include anonymous users, so having Everyone in the group can extend that access to unauthenticated users, which lets an attacker enumerate directory information.

#### Remediation action

ANSSI recommends that the group only include Authenticated Users (S-1-5-11), which is the default when the domain was set up in the Windows 2000-only permissions mode. Remove the other members, for example with Active Directory Users and Computers or `net localgroup "Pre-Windows 2000 Compatible Access" <member> /delete`. Before the change, check that no Windows NT 4.0 system or application still relies on them. The change is easily reversible.

Servers of the Active Directory Certificate Services (AD CS) role are added to the group when the role is installed. ANSSI notes that in most cases the membership is not useful and can be removed.

#### How the test works

Maester does not collect the members of groups, so the pack reads them itself with two read-only
LDAP searches under the domain naming context:

- `(&(objectClass=group)(objectSid=S-1-5-32-554))`, with the SID written as bytes: the group and
  its `member` values, read to the end when the directory returns them in ranges. The group is
  found by its well-known SID, so the test works whatever the language of the domain.
- `(memberOf=<distinguished name of the group>)`: the `objectSid` of each member held in the
  domain, including the foreign security principals that stand for Authenticated Users, Everyone
  and Anonymous Logon.

The members are the `member` values of the group and every object the second search returns.
Active Directory returns an attribute the identity cannot read as if it did not exist (MS-ADTS
3.1.1.4.3). The second search reads `memberOf` on each member, so it still finds the members held
in the domain when only the `member` attribute of the group is hidden. Both attributes belong to
the Membership property set, though, and a deny on that set hides both: an identity that cannot
read group membership sees the group empty. The result names the identity that read.

The test fails when a direct member does not have the SID S-1-5-11. A member is judged by the SID
the directory holds for it, not by its name. A member of another domain of the forest is reported
too: it cannot be Authenticated Users, whose foreign security principal is held in the domain of
the group, and the result shows that its SID was not read. The result names Everyone and Anonymous
Logon; Anonymous Logon is also the subject of the more severe ANSSI-AD-039, so a domain that has it
fails both tests.

ANSSI only forbids additional members, so an empty group passes once the test has verified that the
identity can read group membership (see below). Only direct members are evaluated, a nested
membership is not followed.

The searches use the same domain controller and the same TLS mode as Maester's connection, and
bind with no credential, as the identity that runs Maester. The result names that identity. When
Maester was given a credential, the pack cannot use it: it reads as the identity that runs Maester,
whose read access can differ, and the result says so.

The test does not pass on data it could not read:

- If a search fails, or the group is not found (every domain holds it, so its absence points to
  missing read access), the test is skipped and gives the error or the reason.
- A member held in the domain that the second search did not return has no SID to judge, for
  example when the identity cannot read it. When the test finds no additional member but such
  members exist, it is skipped and gives their number. When it finds one anyway, it fails and gives
  their number in the result.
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
  additional member, it is skipped and gives the number of those members. When it finds one
  anyway, it fails and gives their number in the result. Run Maester as an identity that can read
  group membership.

Each row of the result table starts with the domain that holds the object, read from its distinguished name.

#### Related links

- [ANSSI Active Directory checkpoints: Use of the "Pre-Windows 2000 Compatible Access" group](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_compatible_2000_not_default)
- [Microsoft: Active Directory security groups, Pre-Windows 2000 Compatible Access](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-groups#default-security-groups)
- [Microsoft: Well-known SIDs](https://learn.microsoft.com/windows/win32/secauthz/well-known-sids)
- [Microsoft: Requirements for Network Management Functions on Active Directory Domain Controllers](https://learn.microsoft.com/windows/win32/netmgmt/requirements-for-network-management-functions-on-active-directory-domain-controllers)

<!--- Results --->

%TestResult%
