This test checks that only privileged principals can change the certificate templates of the forest.

A certificate template tells an enterprise certification authority (CA) what to issue and to whom. Whoever can change a template can, for example, let the requester choose the name in the certificate and allow it for logon, then request a certificate for a domain administrator and log on with it.

#### Severity levels

| Condition | ANSSI level | Maester severity |
| --- | --- | --- |
| The template is published by a CA, and a principal outside the privileged set owns it or holds a right usable without a major prerequisite: full control, changing the permissions or the owner, or writing an attribute | 1 | Critical |
| The template is not published, or the right is only potentially dangerous | 2 | High |

A passing result has the most severe level the test can give, Critical.

#### Remediation action

Remove the entries listed in the result and bring the templates back to their default permissions, with the Certificate Templates console (`certtmpl.msc`), `pkiview.msc`, ADSI Edit or `dsacls`. Start with the templates that a CA publishes. Let only administrators own and change templates; give other accounts the right to read and, where needed, to enroll.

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

It reads every object below `CN=Public Key Services,CN=Services` of the Configuration partition,
and keeps the templates and the enrollment services of the CAs. On a template, the right to write
any single attribute counts: one attribute is enough to change what the certificate is worth. A
template is published when the `certificateTemplates` attribute of an enrollment service names it.

Then it compares each entry that allows something with a fixed list of dangerous rights, since
ANSSI does not publish its own. An entry that only applies to child objects is left out, and so is
a right that an earlier deny entry takes away from the same principal, from Everyone or from
Authenticated Users. An owner outside the privileged set is reported too: an owner can always
rewrite the permissions. On a partition root, an organizational unit or a container, an entry that
the objects below inherit is only taken away by a deny entry that they inherit too.

The default permissions of a template (Microsoft, PKI-Certificate-Template class) and the usual
entries for enrollment and autoenrollment give no finding.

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

- the right to enroll (ANSSI-AD-003), which includes all extended rights;
- enrollment services returned without `certificateTemplates`: the directory omits the attribute
  both when it is empty and when the identity cannot read it, so a published template then counts
  as one that is not, with level 2;
- the Domain Admins of the domain that was scanned stay in the privileged set, so a right held by
  those of a child domain is not reported when the test runs there;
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

- A template that a CA publishes but that was not found was deleted or is hidden: it is named and
  the test does not pass. Remove deleted templates from the list of the CA.
- A forest without templates passes. The test is skipped when the container of the PKI objects is
  not found.
- A search finds every object of a container on which the identity has the List Contents right. In
  List Object mode (third character of `dSHeuristics` is 1, which is not the default), whoever
  controls an object can hide it from an identity without that right, and nothing shows that it is
  missing. When the mode is on, or Maester did not return the configuration, the test does not pass.
  When `dSHeuristics` returns no value, as by default, the result says so: an attribute that is not
  readable looks the same.
- An object that is not found, hides its class or its permissions, or cannot be parsed is not
  assessed. When the test finds nothing else, it is skipped and gives the number and the reasons.
  When it finds a right anyway, it fails and gives them in the result.
- The test is skipped when the domain, its SID, the users, the computers or the groups were not
  read, when the RootDSE does not name the partitions, or when a search fails (the result gives
  the error).

#### Rights held by Exchange groups

With its default setup (the shared permissions model), Exchange gives its groups Exchange Trusted Subsystem, Exchange Windows Permissions, Organization Management and Exchange Servers wide rights on the domain object, and many objects inherit them. These groups are not privileged groups, so the test reports their rights. That is intended: attackers have used them to take over accounts and, in the 2019 PrivExchange attack, the domain. ANSSI asks to install the latest cumulative updates of Exchange, which remove the worst entries. Active Directory split permissions remove the entries that Exchange adds for its security groups on the domain object; test that change first, because Exchange administrators lose some tasks. The result adds a note when it lists one of these groups.

#### Related links

- [ANSSI Active Directory checkpoints: Dangerous ACLs expose certificate template objects](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_adcs_template_control)
- [Microsoft: MS-ADTS, Checking Object Visibility](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/4a7705f7-c61e-4020-86a7-41a44fb233e5)
- [Microsoft: PKI-Certificate-Template class, default security descriptor](https://learn.microsoft.com/windows/win32/adschema/c-pkicertificatetemplate)
- [Microsoft: Manage certificate templates](https://learn.microsoft.com/windows-server/identity/ad-cs/manage-certificate-templates)
- [Microsoft: Split permissions in Exchange Server](https://learn.microsoft.com/exchange/permissions/split-permissions/split-permissions)

<!--- Results --->

%TestResult%
