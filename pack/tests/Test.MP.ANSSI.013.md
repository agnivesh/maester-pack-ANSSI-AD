This test checks that the DnsAdmins group has no ordinary members and that only privileged principals control it.

The DNS service usually runs on the domain controllers, and members of DnsAdmins manage it. They control every DNS zone of the domain, and one of their rights can make the service load a program library of their choice (the `ServerLevelPluginDll` setting), which then runs as the domain controller. Microsoft has restricted this, but the restriction can be lifted and cannot be verified from the directory, so ANSSI asks to treat the group as privileged and not to use it.

#### Remediation action

Empty DnsAdmins, and delegate DNS management without it, in the two steps described in ANSSI-AD-029. Then, as ANSSI asks:

- make Domain Admins the owner of the group;
- add an entry that denies Everyone the right to change the owner, the permissions and the members of the group.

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
  the configuration partition. The same groups of another forest are not expected.

It finds the group by its account name, `DnsAdmins`, which Windows does not translate: the group
has no fixed RID. When Maester returned no such group, the pack searches for the account name
alone, since a group can hide its class from a search by class. It follows the members through
nested groups and primary groups, and reads the owner and the permissions of the group. ANSSI gives
this finding one level, so every member and every right is reported as Critical.

Then it compares each entry that allows something with a fixed list of dangerous rights, since
ANSSI does not publish its own. An entry that only applies to child objects is left out, and so is
a right that an earlier deny entry takes away from the same principal, from Everyone or from
Authenticated Users. An owner outside the privileged set is reported too: an owner can always
rewrite the permissions. On a partition root, an organizational unit or a container, an entry that
the objects below inherit is only taken away by a deny entry that they inherit too.

DnsAdmins has no member by default, and the default permissions of a group (Microsoft, Group
class) give no finding. A member that is a privileged account is accepted: ANSSI reports members
that are not privileged.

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
in any case. When this test finds no such right, it passes all the same: an administrator missing
from the list cannot hide a right of somebody else.

When a privileged group holds one of these groups, or the Guest account, the accounts in it are
still judged as ordinary ones, unless they are privileged in another way. The result says which
one it is: repair that first.

The searches use the domain controller and the TLS mode of Maester's connection, send the LDAP SD
flags control set to owner, group and DACL (never the SACL), and bind with no credential, as the
identity that runs Maester. The result names that identity. When Maester was given a credential,
the pack cannot use it: it reads as the identity that runs Maester, whose read access can differ,
and the result says so.

Some things are not checked:

- the rights that DnsAdmins itself holds on the DNS container (ANSSI-AD-029);
- the configuration of the DNS servers;
- accounts of the domain that are privileged only through a group of another domain, when nothing
  shows it. In a child domain, an account or group is expected too when its own `memberOf`, or that
  of a security group of this domain above it, names Schema Admins, Enterprise Admins or Enterprise
  Key Admins of the forest root, compared by SID. Only security groups count on the way up, at most
  20 in a chain. A domain controller shows these groups only when it is a global catalog, and never
  shows the Administrators group of the root. Groups of the root domain are not followed, so an
  account in Enterprise Admins through a nested group of the root is not recognized. Otherwise the
  rights of such an account are reported: check in the root domain whether it is an administrator
  there. When the search for the groups fails, the rights are reported too, and the result says
  that the groups could not be read. The same holds for the members of DnsAdmins;
- conditions: an entry with a condition (a callback entry) is read as if the condition were met,
  and a conditional deny never takes a right away, so the test can report more than needed;
- deny entries for other groups, which can only make the test report more than needed;
- the members of a reported group: the group itself is outside the privileged set.

The test does not pass on data it could not read:

- DnsAdmins without any member is taken as empty, as it is by default: a restriction on reading
  its members would go unnoticed, and the result says so. A member that only the `memberOf`
  attribute of the account shows is counted, and the result then says that others may be hidden.
- A member that was not collected, such as an account of another domain, may be privileged: it is
  named and the test is skipped. Everyone, Authenticated Users and other groups of ordinary
  accounts are findings as members.
- The members can also be incomplete when the primary group of an account, or the SID of the group
  or of one nested in it, was not read: the test is then skipped if it finds nothing else. When
  the permissions of the group cannot be read, its members are still judged.
- When only the search for the account name finds DnsAdmins, the test does not pass, and the result
  names the object: the group may hide its class, which whoever owns it can arrange. Its members,
  owner and permissions are still judged as those of a group, so a finding fails the test. An object
  whose class or account type shows something else, such as a user, is not the group. An account
  whose primary group is this group, or one nested in it, is searched for without its class, when
  the SID of that group was read; one that hides its class is named, and may be privileged.
- When no group named DnsAdmins is found, the test passes only if the container
  `CN=MicrosoftDNS,CN=System` is not found either, which means that the domain has no Microsoft
  DNS service; otherwise it is skipped: the group hides its account name too, or was renamed. An
  identity from which both are hidden would see the same, and the result says so. The test is
  skipped too when the search for the account name fails.
- An account whose primary group is DnsAdmins, and the group itself, are found by a search, which
  finds every object of a container on which the identity has the List Contents right. In List
  Object mode (third character of `dSHeuristics` is 1, which is not the default), whoever controls
  an object can hide it from an identity without that right, and nothing shows that it is missing.
  When the mode is on, or Maester did not return the configuration that holds it, the test does not
  pass. When `dSHeuristics` returns no value, as by default, the result says so: an attribute that
  is not readable looks the same.
- An object that is not found, hides its class or its permissions, or cannot be parsed is not
  assessed. When the test finds nothing else, it is skipped and gives the number and the reasons.
  When it finds a right anyway, it fails and gives them in the result.
- The test is skipped when the domain, its SID, the users, the computers or the groups were not
  read, when the RootDSE does not name the partitions, or when a search fails (the result gives
  the error).

#### Rights held by Exchange groups

With its default setup (the shared permissions model), Exchange gives its groups Exchange Trusted Subsystem, Exchange Windows Permissions, Organization Management and Exchange Servers wide rights on the domain object, and many objects inherit them. These groups are not privileged groups, so the test reports their rights. That is intended: attackers have used them to take over accounts and, in the 2019 PrivExchange attack, the domain. ANSSI asks to install the latest cumulative updates of Exchange, which remove the worst entries. Active Directory split permissions remove the entries that Exchange adds for its security groups on the domain object; test that change first, because Exchange administrators lose some tasks. The result adds a note when it lists one of these groups.

#### Related links

- [ANSSI Active Directory checkpoints: Dangerous permissions on the DnsAdmins group](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_dnsadmins)
- [Microsoft: MS-ADTS, Checking Object Visibility](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/4a7705f7-c61e-4020-86a7-41a44fb233e5)
- [Microsoft: Active Directory security groups, DnsAdmins](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-groups#dnsadmins)
- [Microsoft: CVE-2021-40469, Windows DNS Server Remote Code Execution Vulnerability](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-40469)
- [Microsoft: Group class, default security descriptor](https://learn.microsoft.com/windows/win32/adschema/c-group)
- [Microsoft: Split permissions in Exchange Server](https://learn.microsoft.com/exchange/permissions/split-permissions/split-permissions)

<!--- Results --->

%TestResult%
