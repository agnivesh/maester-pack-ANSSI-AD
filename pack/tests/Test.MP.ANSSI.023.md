This test checks that only privileged principals can control the computer objects of the domain controllers.

Whoever controls the computer object of a domain controller can, for example, let another account act on behalf of any user towards it, or reset its password, and from there read the secrets of every account of the domain. On a read-only domain controller (RODC), an attacker gets the secrets it may store and becomes its local administrator: the `managedBy` attribute of the object names who that is.

#### Severity levels

| Condition | ANSSI level | Maester severity |
| --- | --- | --- |
| A principal outside the privileged set owns the object, or has full control, the right to change its permissions or owner, to write all its attributes, all extended rights, to configure resource-based delegation or its key credentials, or another right usable without a major prerequisite; or, on an RODC, it is named in `managedBy` or can write it | 1 | Critical |
| It has another potentially dangerous right, such as writing a service principal name; or, on an RODC, it can write the lists of the secrets that the server may store (`msDS-RevealOnDemandGroup`, `msDS-NeverRevealGroup`), which helps only with control of the server | 2 | High |

A passing result has the most severe level the test can give, Critical.

#### Remediation action

Remove the entries listed in the result from the computer objects, for example with Active Directory Users and Computers (Security tab) or `dsacls`, or give the objects back to Domain Admins when the owner is reported. ANSSI asks that accounts with rights on domain controllers be treated as privileged and be members of Domain Admins or Enterprise Admins. In an administration forest, a delegated domain local group is tolerated when its own permissions are stricter than those of AdminSDHolder.

A common cause is an ordinary account that joined the server to the domain before it became a domain controller: it keeps the rights of the creator. Name a privileged group in `managedBy` of an RODC, or clear it.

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

It finds the domain controllers among the computers that Maester collects, by their account flags,
their entry in the sites or their primary group, and reads the owner and the permissions of each
computer object.

Then it compares each entry that allows something with a fixed list of dangerous rights, since
ANSSI does not publish its own. An entry that only applies to child objects is left out, and so is
a right that an earlier deny entry takes away from the same principal, from Everyone or from
Authenticated Users. An owner outside the privileged set is reported too: an owner can always
rewrite the permissions. On a partition root, an organizational unit or a container, an entry that
the objects below inherit is only taken away by a deny entry that they inherit too. A deny entry
for a property set also takes away the write of an attribute in it; one for a single attribute
does not take away the write of a whole set.

The default permissions of a computer object (Microsoft, Computer class) give no finding when an
administrator created it. They give the creator control of the account restrictions, which include
resource-based delegation, so a creator who is not privileged is reported. The right to write the
members of a group, which Exchange adds and computers inherit, grants nothing on a computer and is
not reported.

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

- an RODC returned without `managedBy`: the directory omits the attribute both when it is not set
  and when the identity cannot read it, so a hidden manager goes unnoticed;
- the organizational unit of the domain controllers (ANSSI-AD-049) and the GPOs that apply to them
  (ANSSI-AD-030);
- accounts of the domain that are privileged only through a group of another domain, when nothing
  shows it. In a child domain, an account or group is expected too when its own `memberOf`, or that
  of a security group of this domain above it, names Schema Admins, Enterprise Admins or Enterprise
  Key Admins of the forest root, compared by SID. Only security groups count on the way up, at most
  20 in a chain. A domain controller shows these groups only when it is a global catalog, and never
  shows the Administrators group of the root. Groups of the root domain are not followed, so an
  account in Enterprise Admins through a nested group of the root is not recognized. Otherwise the
  rights of such an account are reported: check in the root domain whether it is an administrator
  there. When the search for the groups fails, the rights are reported too, and the result says
  that the groups could not be read. This holds for the owner and the permissions only: such an
  account in `managedBy` of an RODC can still be reported;
- conditions: an entry with a condition (a callback entry) is read as if the condition were met,
  and a conditional deny never takes a right away, so the test can report more than needed;
- deny entries for other groups, which can only make the test report more than needed;
- the members of a reported group: the group itself is outside the privileged set.

The test does not pass on data it could not read:

- A manager of an RODC that was not collected, such as an account of another domain, may be
  privileged: it is named and the test is skipped.
- A domain controller entry of the sites that names no computer account is not assessed, since not
  even its domain is known. The result names it.
- The test is skipped when no domain controller was returned. One that the sites show, but whose
  computer object was not returned, is not assessed.
- An object that is not found, hides its class or its permissions, or cannot be parsed is not
  assessed. When the test finds nothing else, it is skipped and gives the number and the reasons.
  When it finds a right anyway, it fails and gives them in the result.
- The test is skipped when the domain, its SID, the users, the computers or the groups were not
  read, when the RootDSE does not name the partitions, or when a search fails (the result gives
  the error).

#### Rights held by Exchange groups

With its default setup (the shared permissions model), Exchange gives its groups Exchange Trusted Subsystem, Exchange Windows Permissions, Organization Management and Exchange Servers wide rights on the domain object, and many objects inherit them. These groups are not privileged groups, so the test reports their rights. That is intended: attackers have used them to take over accounts and, in the 2019 PrivExchange attack, the domain. ANSSI asks to install the latest cumulative updates of Exchange, which remove the worst entries. Active Directory split permissions remove the entries that Exchange adds for its security groups on the domain object; test that change first, because Exchange administrators lose some tasks. The result adds a note when it lists one of these groups.

#### Related links

- [ANSSI Active Directory checkpoints: Dangerous ACLs expose domain controller objects](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_permissions_dc)
- [Microsoft: Computer class, default security descriptor](https://learn.microsoft.com/windows/win32/adschema/c-computer)
- [Microsoft: MS-ADTS, Read-Only Domain Controller Object](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/73d11ea7-e634-453e-944d-559654cc91c5)
- [Microsoft: Split permissions in Exchange Server](https://learn.microsoft.com/exchange/permissions/split-permissions/split-permissions)

<!--- Results --->

%TestResult%
