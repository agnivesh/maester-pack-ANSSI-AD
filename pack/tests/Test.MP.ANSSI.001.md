This test checks that only privileged principals can control the certificate containers and the certification authority objects of the forest.

Active Directory tells every computer of the forest which certification authorities (CAs) to trust, and which of them may issue certificates for logon. Whoever can write to these containers can add a CA of their own or publish certificate templates on an enrollment service, then issue a certificate for any user or service and log on with it.

#### Remediation action

Remove the entries listed in the result and bring the containers back to their default permissions, with ADSI Edit or `ldp`. The account that installed a CA can keep rights on these objects: remove them. When a CA was moved to another server, remove the entries of the old one.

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

It reads every object below `CN=Public Key Services,CN=Services` of the Configuration partition
and judges the containers, the CA objects (including the `NTAuthCertificates` store), the
enrollment services, the CRL distribution points and the key recovery agents. The templates are
the subject of ANSSI-AD-002.

ANSSI describes the danger as adding a malicious CA. The test therefore reports full control, the
rights to change the permissions, the owner or all attributes, to write `cACertificate`, to write
`certificateTemplates` on an enrollment service, and to create child objects. ANSSI gives this
finding one level, so every right is Critical.

Then it compares each entry that allows something with a fixed list of dangerous rights, since
ANSSI does not publish its own. An entry that only applies to child objects is left out, and so is
a right that an earlier deny entry takes away from the same principal, from Everyone or from
Authenticated Users. An owner outside the privileged set is reported too: an owner can always
rewrite the permissions. On a partition root, an organizational unit or a container, an entry that
the objects below inherit is only taken away by a deny entry that they inherit too.

Two more principals have rights after the installation of an enterprise CA, and are expected only
where documented (never on shared objects such as `NTAuthCertificates` or the container
`CN=Certification Authorities` itself):

- the Cert Publishers group of the scanned domain and of the forest root domain, on the `CN=AIA`
  and `CN=CDP` containers and the objects below them, and on the CA objects below
  `CN=Certification Authorities`, where Microsoft documents full control (never on
  `pKIEnrollmentService` objects). A member of the group can replace the certificate of a root CA
  there, so it should hold the servers of the CAs only. The test does not judge its members: list
  them with `net localgroup "Cert Publishers"` on a domain controller;
- the server of a CA, on the objects of that CA only. Microsoft documents this right for its AIA
  object and its CRL distribution points. The server is accepted when the enrollment service names
  it, shares a certificate with the AIA object of the CA, and the CA has a CRL distribution point
  under the name of the server. It is never accepted on the objects that all CAs share, such as
  `NTAuthCertificates`.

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

- the certificates that the containers hold (ANSSI-AD-004);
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

- The server of a CA in another domain of the forest is not among the computers that Maester
  collects, so its SID is not known. The result names the server, and rights of accounts of other
  domains on the objects of that CA are then named as ones that may be legitimate: the test does
  not pass. Nor does it when a server cannot be tied to its CA, for example after a move to a new
  server; its own rights are then findings.
- The test is skipped when the container of the PKI objects is not found or holds no object.
- A search finds every object of a container on which the identity has the List Contents right. In
  List Object mode (third character of `dSHeuristics` is 1, which is not the default), whoever
  controls an object can hide it from an identity without that right, and nothing shows that it is
  missing. When the mode is on, or Maester did not return the configuration, the test does not pass.
  When `dSHeuristics` returns no value, as by default, the result says so: an attribute that is not
  readable looks the same.
- When the certificates of the CAs cannot be read, no server can be recognised as that of a CA.
  The rights of the computer that an enrollment service names, on the objects of that CA, are then
  listed as ones that may be legitimate, and the test does not pass. Other rights are still
  findings.
- An object that is not found, hides its class or its permissions, or cannot be parsed is not
  assessed. When the test finds nothing else, it is skipped and gives the number and the reasons.
  When it finds a right anyway, it fails and gives them in the result.
- The test is skipped when the domain, its SID, the users, the computers or the groups were not
  read, when the RootDSE does not name the partitions, or when a search fails (the result gives
  the error).

#### Rights held by Exchange groups

With its default setup (the shared permissions model), Exchange gives its groups Exchange Trusted Subsystem, Exchange Windows Permissions, Organization Management and Exchange Servers wide rights on the domain object, and many objects inherit them. These groups are not privileged groups, so the test reports their rights. That is intended: attackers have used them to take over accounts and, in the 2019 PrivExchange attack, the domain. ANSSI asks to install the latest cumulative updates of Exchange, which remove the worst entries. Active Directory split permissions remove the entries that Exchange adds for its security groups on the domain object; test that change first, because Exchange administrators lose some tasks. The result adds a note when it lists one of these groups.

#### Related links

- [ANSSI Active Directory checkpoints: Dangerous ACLs expose certificate containers](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_adcs_control)
- [Microsoft: MS-ADTS, Checking Object Visibility](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/4a7705f7-c61e-4020-86a7-41a44fb233e5)
- [Microsoft: Migrate a Certification Authority, permissions on the AIA and CDP containers](https://learn.microsoft.com/windows-server/identity/ad-cs/migrate-certification-authority)
- [Microsoft: Event ID 91, permissions that a CA requires on the containers and objects](https://learn.microsoft.com/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc774525(v=ws.10))
- [Microsoft: Certification-Authority class, default security descriptor](https://learn.microsoft.com/windows/win32/adschema/c-certificationauthority)
- [Microsoft: PKI objects in Active Directory](https://learn.microsoft.com/windows-server/identity/ad-cs/monitor-ad-cs-health-enterprise-pki)
- [Microsoft: Split permissions in Exchange Server](https://learn.microsoft.com/exchange/permissions/split-permissions/split-permissions)

<!--- Results --->

%TestResult%
