This test checks that ordinary accounts cannot choose the name in a certificate from an old (version 1) certificate template.

This check is not part of the ANSSI checklist. TrustedSec described the weakness in October 2024 as "EKUwu", also known as ESC15 (CVE-2024-49019). Windows installs templates of schema version 1 that let the requester name the certificate, such as Web Server. By default only administrators may enroll in them. When ordinary accounts may enroll too, each of them can get a certificate in any name, for example that of an internal web site, and stand in for it.

On a certification authority (CA) without the update of November 2024, the requester can also add usages to the request for such a template. The certificate can then be used to log on as any user, administrators included. Microsoft advises looking for exactly these templates: version 1, the name "supplied in the request", and the right to enroll for a broad set of accounts.

The severity is High. The directory does not show whether a CA has the update, so the test cannot tell whether logging on as another user is possible. The right is a finding either way.

#### Remediation action

- Install the security updates on every CA.
- Remove the right to enroll of ordinary accounts (`certtmpl.msc`, Security tab). Give it to the administrators of the servers that need such certificates.
- If the template is not used, unpublish it (`certsrv.msc`, Certificate Templates).
- If more accounts need it, duplicate the template, which makes it version 2 or later, and ask for a CA manager's approval (Issuance Requirements tab).

#### How the test works

It reads the certificate templates below `CN=Public Key Services,CN=Services` of the Configuration partition, as ANSSI-AD-003 does, and judges a template when all of these hold:

- a CA publishes it;
- its schema version (`msPKI-Template-Schema-Version`) is 1, or the attribute is missing: a CA treats both alike ([MS-WCCE] 3.2.2.6.2.1.4.2);
- the requester supplies the subject or the alternative name (`msPKI-Certificate-Name-Flag`, 0x1 or 0x10000);
- it needs no approval: the enrollment flags do not hold the requests (0x2) and `msPKI-RA-Signature` is 0.

Every right to enroll that a principal outside the privileged set holds on such a template is a finding: the enrollment right, all extended rights, or full control. The privileged set is that of ANSSI-AD-003, and so are the rules for a right that may be legitimate, for deny entries and for conditions.

Templates that another check reports are left to it: those whose certificate can be used to log on, or that set no usage (ANSSI-AD-003), and those for enrollment agents (check 105). The result counts the templates that need an approval and those that no CA publishes. They are no finding.

On a default installation the test passes: only administrators may enroll in the version 1 templates that let the requester name the certificate. Microsoft confirms this for Web Server.

The test does not pass on data it could not read:

- A template whose name flags, permissions or class were not returned is not assessed, and neither is one that a CA publishes but that was not found. The result names them. The rules for templates and CAs that could not be read are those of check 104.
- In List Object mode (third character of `dSHeuristics` is 1), an object can be hidden without a trace. The test does not pass then, unless it finds a right.
- The directory omits an attribute that the identity may not read, so it looks like one that is not set. A newer template whose schema version is hidden is judged as version 1.

Some things are not checked:

- whether a CA has the update of November 2024;
- templates of version 2 and later that let the requester name a certificate that is not for logon. The requester cannot add usages to them, but can still choose the name;
- who may request certificates from the CA itself, and the CA's other settings.

#### Related links

- [Microsoft: CVE-2024-49019, Active Directory Certificate Services elevation of privilege](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-49019)
- [TrustedSec: EKUwu, not just another AD CS ESC](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc)
- [Microsoft: MS-CRTD, msPKI-Template-Schema-Version](https://learn.microsoft.com/openspecs/windows_protocols/ms-crtd/bf5bd40c-0d4d-44bd-870e-8a6bdea3ca88)
- [Microsoft: MS-WCCE, Verify Certificate Template Version](https://learn.microsoft.com/openspecs/windows_protocols/ms-wcce/ced1442c-7bab-463f-aa6a-616085be36c7)
- [Microsoft: Manage certificate templates](https://learn.microsoft.com/windows-server/identity/ad-cs/manage-certificate-templates)

<!--- Results --->

%TestResult%
