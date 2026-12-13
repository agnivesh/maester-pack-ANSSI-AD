This test checks that only privileged principals can change the group policies that apply to privileged accounts.

A group policy object (GPO) can run scripts, create tasks and change security settings on every computer and for every user it applies to. Whoever can change a GPO that applies to an administrator or to a domain controller can run code there and take over the domain.

#### Remediation action

Remove the entries listed in the result with the Group Policy Management console (Delegation tab of the GPO), which changes the GPO in the directory and its files in SYSVOL together, as ANSSI advises. Before you accept a delegation, check that everyone behind it should really be a domain administrator: ANSSI asks to treat them, members of groups included, as privileged and to protect them as such.

#### How the test works

The test first works out which principals are expected to have such rights:

- the accounts and groups that ANSSI's checklist calls privileged: Administrators, Domain Admins,
  Domain Controllers, Schema Admins, Enterprise Admins, Key Admins, Enterprise Key Admins, and the
  Account, Server, Print and Backup Operators, found by SID, with their members, direct, nested or
  through the primary group. Maester collects the accounts and groups; the pack reads the `member`
  attribute of the groups, `memberOf` of their members and the primary groups of the users itself;
- the principals to which Windows gives rights by default: Local System, Enterprise Domain
  Controllers, Principal Self, Administrators, and the Domain Admins, Domain Controllers, Key
  Admins and Enterprise Key Admins groups of the domain;
- Domain Admins, Domain Controllers, Schema Admins, Enterprise Admins, Enterprise Key Admins and
  Enterprise Read-only Domain Controllers of the forest root domain, whose SID is that of the
  domain itself, or comes from the trust with the root or from the cross-reference of the root in
  the configuration partition. The same groups of another forest are not
  expected.

It works out the GPOs that apply to each privileged account from the links (`gPLink`) of:

- the organizational units above the account and the domain root, taking into account disabled
  links, blocked inheritance and enforced links;
- the sites that hold a domain controller of the domain, since domain controllers are members of a
  privileged group. A blocked inheritance is not taken into account for these.

It then reads the owner and the permissions of each of these GPOs. ANSSI gives this finding one
level, so every right is reported as Critical.

Then it compares each entry that allows something with a fixed list of dangerous rights, since
ANSSI does not publish its own. An entry that only applies to child objects is left out, and so is
a right that an earlier deny entry takes away from the same principal, from Everyone or from
Authenticated Users. An owner outside the privileged set is reported too: an owner can always
rewrite the permissions. On a partition root, an organizational unit or a container, an entry that
the objects below inherit is only taken away by a deny entry that they inherit too.

The default permissions of a GPO (Microsoft, Group-Policy-Container class) give full control to
its creator: a GPO made by an account that is not privileged, such as a member of Group Policy
Creator Owners, is reported. The right to apply the policy is not.

A principal outside the privileged set may still be privileged when something that concerns it was
not read: its own primary group; for a SID that was not collected, a member of a privileged group
that could not be identified or that the group hides; for a SID of another domain, also an unknown
forest root domain. Its rights are then listed in a table of their own, up to 20, each with the
reason, and they do not make the test fail: without another finding the test is skipped. When the
members of a privileged group could not be read at all, this holds for every principal. When such
a group only hides some members, or holds one that could not be identified, an account is in doubt
unless its primary group and every group above it were returned with their SID, and, when members
are hidden, its own `memberOf` attribute returned at least one group: an empty value can also mean
that the attribute is not readable. Rights of Everyone, Authenticated Users, Anonymous Logon,
Users, Guests, Pre-Windows 2000 Compatible Access, Domain Users and Domain Computers are findings
in any case. The list also says which objects this test has to check, so the test does not pass
while the list may lack some, even when it finds nothing. A member of another domain or forest in
a privileged group is enough for that.

In a child domain, Administrators holds the Enterprise Admins group of the forest root by default.
A domain controller of the child domain does not hold the members of that group, so they are not
checked there: every pass and every failure says so. **Run the pack against the forest root domain
too.** Neither run judges an account of this domain that is an administrator only through that
group: the run against the root names it as a member that could not be followed, and does not pass.
This one group does not prevent a pass. The test recognizes it by its SID (the SID of the forest
root followed by 519), never by its name: the pack reads `member` again with the LDAP control for
extended names (1.2.840.113556.1.4.529), which returns the SID with each name. If the SID of the
group or of the root does not come back, the list is incomplete. In the forest root domain, members
from child domains cannot be followed, and the list is then incomplete too.

When a privileged group holds one of these groups, or the Guest account, the accounts in it are
still judged as ordinary ones, unless they are privileged in another way. The result says which
one it is: repair that first.

The searches use the domain controller and the TLS mode of Maester's connection, send the LDAP SD
flags control set to owner, group and DACL (never the SACL), and bind with no credential, as the
identity that runs Maester. The result names that identity. When Maester was given a credential,
the pack cannot use it: it reads as the identity that runs Maester, whose read access can differ,
and the result says so.

Some things are not checked:

- a `gPLink` that the identity cannot read: the directory returns such a container as one without
  links, so a GPO can be missed;
- security filtering, WMI filters and the part of the GPO that is switched off: the GPO is judged
  even when it does not apply in the end;
- the permissions of the files of the GPO in SYSVOL;
- the GPOs of the sites of administrator workstations, which depend on their addresses;
- accounts of the domain that are privileged only through a group of another domain, when nothing
  shows it. In a child domain, an account or group is expected too when its own `memberOf`, or that
  of a security group of this domain above it, names Schema Admins, Enterprise Admins or Enterprise
  Key Admins of the forest root, compared by SID. Only security groups count on the way up, at most
  20 in a chain. A domain controller shows these groups only when it is a global catalog, and never
  shows the Administrators group of the root. Groups of the root domain are not followed, so an
  account in Enterprise Admins through a nested group of the root is not recognized. Otherwise the
  rights of such an account are reported: check in the root domain whether it is an administrator
  there. When the search for the groups fails, the rights are reported too, and the result says
  that the groups could not be read;
- conditions: an entry with a condition (a callback entry) is read as if the condition were met,
  and a conditional deny never takes a right away, so the test can report more than needed;
- deny entries for other groups, which can only make the test report more than needed;
- the members of a reported group: the group itself is outside the privileged set.

The test does not pass on data it could not read:

- A GPO that no longer exists but is still linked is not assessed, and neither are a GPO of
  another domain, a link with a malformed name and a `gPLink` that cannot be read to its end. The
  result names them: remove links to deleted GPOs, or the test cannot pass.
- A domain controller entry of the sites that names no computer account is not assessed, since not
  even its domain is known. The result names it.
- The test is skipped when the domain controllers were not returned, or when no GPO was found: the
  default domain policy applies in every domain.
- An account that is privileged only through its primary group is found by a search, which finds
  every object of a container on which the identity has the List Contents right. In List Object
  mode (third character of `dSHeuristics` is 1, which is not the default), whoever controls an
  object can hide it from an identity without that right, and nothing shows that it is missing.
  When the mode is on, or Maester did not return the configuration, the test does not pass. When
  `dSHeuristics` returns no value, as by default, the result says so: an attribute that is not
  readable looks the same.
- An object can hide its class, and a search by class then misses it. A member of a privileged
  group, or of a group nested in one, that hides its class cannot be followed, and the test does not
  pass. Accounts whose primary group is one of these groups are also searched by `primaryGroupID`
  alone, and Key Admins and Enterprise Key Admins by their SID when Maester did not return them, so
  they cannot hide in this way. A group that hides its class and is in no privileged group makes
  nobody privileged and does not count. Two things go unnoticed, and the test can still pass: an
  account that is privileged only through its primary group and hides both its class and its
  `primaryGroupID`, and objects in a container whose contents the identity may not list, which
  whoever owns an organizational unit can arrange. The result names the second limit.
- The domain root and the Domain Controllers organizational unit link a GPO by default. When the
  directory returns no `gPLink` for one of them, the attribute is probably not readable for the
  identity, and the test does not pass. When a container of a privileged account is not found, the
  GPOs of this account are not assessed; the others still are.
- An object that is not found, hides its class or its permissions, or cannot be parsed is not
  assessed. When the test finds nothing else, it is skipped and gives the number and the reasons.
  When it finds a right anyway, it fails and gives them in the result.
- The test is skipped when the domain, its SID, the users, the computers or the groups were not
  read, when the RootDSE does not name the partitions, or when a search fails (the result gives
  the error).

#### Rights held by Exchange groups

With its default setup (the shared permissions model), Exchange gives its groups Exchange Trusted Subsystem, Exchange Windows Permissions, Organization Management and Exchange Servers wide rights on the domain object, and many objects inherit them. These groups are not privileged groups, so the test reports their rights. That is intended: attackers have used them to take over accounts and, in the 2019 PrivExchange attack, the domain. ANSSI asks to install the latest cumulative updates of Exchange, which remove the worst entries. Active Directory split permissions remove the entries that Exchange adds for its security groups on the domain object; test that change first, because Exchange administrators lose some tasks. The result adds a note when it lists one of these groups.

#### Related links

- [ANSSI Active Directory checkpoints: Dangerous ACLs expose GPOs applied to privileged group members](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_permissions_gpo_priv)
- [Microsoft: MS-ADTS, Checking Object Visibility](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/4a7705f7-c61e-4020-86a7-41a44fb233e5)
- [Microsoft: Group-Policy-Container class, default security descriptor](https://learn.microsoft.com/windows/win32/adschema/c-grouppolicycontainer)
- [Microsoft: Split permissions in Exchange Server](https://learn.microsoft.com/exchange/permissions/split-permissions/split-permissions)

<!--- Results --->

%TestResult%
