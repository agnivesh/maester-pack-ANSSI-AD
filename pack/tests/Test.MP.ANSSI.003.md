This test checks that ordinary accounts cannot request a logon certificate in the name of somebody else.

Some certificate templates let the requester write the name that goes into the certificate, and the certification authority (CA) does not check it. When such a certificate can also be used to log on, for example with a smart card, whoever may enroll gets a certificate for any user and logs on as that user. ANSSI notes that the forest can be compromised at once when Authenticated Users, Domain Users or Domain Computers may enroll.

#### Remediation action

ANSSI gives three options, by priority:

- If the CA is not used for logon with smart cards or for RADIUS (PEAP, EAP-TLS), remove its certificate from the `NTAuthCertificates` store, with `pkiview.msc` or `certutil`. This does not affect certificates for TLS.
- If the requester does not need to choose the name, have the CA build it from Active Directory: Subject Name tab of the template in `certtmpl.msc`.
- If the template must let the requester choose, allow only privileged principals to enroll.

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

It reads the templates below `CN=Public Key Services,CN=Services` of the Configuration partition,
and judges those for which both of these hold:

- the requester supplies the subject or the alternative name (`msPKI-Certificate-Name-Flag`, 0x1
  or 0x10000);
- the certificate can be used to log on: either its extended key usage (`pKIExtendedKeyUsage`) or
  its application policy (`msPKI-Certificate-Application-Policy`) contains Client Authentication,
  PKINIT Client Authentication, Smart Card Logon, Any Purpose or Any Application Policy
  (1.3.6.1.4.1.311.10.12.1, "no restrictions on the applications that can use the certificate"),
  or both attributes are empty, which sets no limit.

Every right to enroll that a principal outside the privileged set holds on such a template is a
finding: the enrollment right, all extended rights, or full control.

A right that an earlier deny entry takes away from the same principal, from Everyone or from
Authenticated Users is left out. The result says which of the templates a CA trusted for logon
publishes without asking for an approval, so that the attack works today, and which need an
approval before a certificate is issued. Both kinds are findings in any case, since ANSSI does not
exclude them.

None of the templates that Windows installs combines a name supplied by the requester, a usage for
logon and the right of ordinary accounts to enroll.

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

- the rights to change a template (ANSSI-AD-002), which lead to the same result;
- who may request certificates from the CA itself, and enrollment agents;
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

- A template whose name flags, permissions or class were not returned is not assessed, and neither
  is one that a CA publishes but that was not found. The result names them, and the test does not
  pass.
- A CA whose certificates were not read is not recognised as trusted for logon. This only affects
  the remark in the result.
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

#### Related links

- [ANSSI Active Directory checkpoints: Dangerous enrollment permission on authentication certificate templates](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_adcs_template_auth_enroll_with_name)
- [Microsoft: MS-ADTS, Checking Object Visibility](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/4a7705f7-c61e-4020-86a7-41a44fb233e5)
- [Microsoft: MS-CRTD, msPKI-Certificate-Name-Flag](https://learn.microsoft.com/openspecs/windows_protocols/ms-crtd/1192823c-d839-4bc3-9b6b-fa8c53507ae1)
- [Microsoft: Manage certificate templates](https://learn.microsoft.com/windows-server/identity/ad-cs/manage-certificate-templates)

<!--- Results --->

%TestResult%
