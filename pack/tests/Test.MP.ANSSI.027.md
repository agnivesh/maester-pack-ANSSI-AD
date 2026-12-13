This test checks that only privileged principals can control the roots of the Active Directory partitions.

Each Active Directory partition (naming context) has a root object, and what is below it inherits many of its permissions. Whoever can change the permissions of the domain root, or replicate the secrets of the domain from it, controls the whole domain.

#### Severity levels

| Condition | ANSSI level | Maester severity |
| --- | --- | --- |
| A principal outside the privileged set owns the object, or has full control, the right to change its permissions or owner, to write all its attributes, all extended rights, to replicate the secrets of the domain, to link a GPO, to reset passwords or to write the members of groups in the domain | 1 | Critical |
| It has another potentially dangerous right, such as creating objects at the root | 2 | High |

A passing result has the most severe level the test can give, Critical.

#### Remediation action

Bring the roots listed in the result back to their default permissions, for example with ADSI Edit, `ldp` or `dsacls`. ANSSI strongly advises against changing them, and names these cases:

- Exchange Windows Permissions and Exchange Trusted Subsystem: install the latest updates of Exchange, which remove the worst entries.
- The Microsoft Entra Connect account (MSOL): it needs the right to replicate password hashes when password hash synchronisation is used, and is then as sensitive as a domain controller. Restrict its other rights with the `Set-ADSyncRestrictedPermissions` cmdlet, and protect the account and its server as privileged.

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

It reads the owner and the permissions of five roots: the domain, the Configuration partition, the
Schema partition, and the DomainDnsZones and ForestDnsZones partitions. An entry about one
attribute, such as the members of groups, the links of GPOs or the file path of a GPO, counts on a
root only when the objects below that have the attribute inherit it. The DNS partitions hold no
such objects, so only general rights are reported there.

Then it compares each entry that allows something with a fixed list of dangerous rights, since
ANSSI does not publish its own. An entry that only applies to child objects is left out, and so is
a right that an earlier deny entry takes away from the same principal, from Everyone or from
Authenticated Users. An owner outside the privileged set is reported too: an owner can always
rewrite the permissions. On a partition root, an organizational unit or a container, an entry that
the objects below inherit is only taken away by a deny entry that they inherit too. A deny entry
for a property set also takes away the write of an attribute in it; one for a single attribute
does not take away the write of a whole set.

The default permissions that Microsoft documents for the roots (Domain-DNS, Configuration and DMD
classes), and the entries that adprep adds for Key Admins and Enterprise Key Admins, give no
finding.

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

- entries that only apply to objects below the root: their effect is checked on the domain
  controllers (ANSSI-AD-023), the privileged accounts (ANSSI-AD-033), their organizational units
  (ANSSI-AD-049) and GPOs (ANSSI-AD-030);
- application partitions other than the two for DNS;
- the roots of other domains of the forest;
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

- A DNS partition that the domain controller does not list among its own is on other domain
  controllers or does not exist. It is named and the test does not pass: run it against a domain
  controller that hosts DNS.
- An object that is not found, hides its class or its permissions, or cannot be parsed is not
  assessed. When the test finds nothing else, it is skipped and gives the number and the reasons.
  When it finds a right anyway, it fails and gives them in the result.
- The test is skipped when the domain, its SID, the users, the computers or the groups were not
  read, when the RootDSE does not name the partitions, or when a search fails (the result gives
  the error).

#### Rights held by Exchange groups

With its default setup (the shared permissions model), Exchange gives its groups Exchange Trusted Subsystem, Exchange Windows Permissions, Organization Management and Exchange Servers wide rights on the domain object, and many objects inherit them. These groups are not privileged groups, so the test reports their rights. That is intended: attackers have used them to take over accounts and, in the 2019 PrivExchange attack, the domain. ANSSI asks to install the latest cumulative updates of Exchange, which remove the worst entries. Active Directory split permissions remove the entries that Exchange adds for its security groups on the domain object; test that change first, because Exchange administrators lose some tasks. The result adds a note when it lists one of these groups.

#### Related links

- [ANSSI Active Directory checkpoints: Dangerous ACLs expose a naming context root](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_permissions_naming_context)
- [Microsoft: Domain-DNS class, default security descriptor](https://learn.microsoft.com/windows/win32/adschema/c-domaindns)
- [Microsoft: Domain-wide updates of adprep](https://learn.microsoft.com/windows-server/identity/ad-ds/deploy/domain-wide-updates)
- [Microsoft: Split permissions in Exchange Server](https://learn.microsoft.com/exchange/permissions/split-permissions/split-permissions)

<!--- Results --->

%TestResult%
