This test checks that ordinary accounts cannot get a certificate for any purpose from a certification authority (CA).

This check is not part of the ANSSI checklist. SpecterOps described it in June 2021 as ESC2 ("Certified Pre-Owned"): someone who may enroll in a published template without a usage limit gets a certificate that works for anything, for example to log on as themselves with a stolen key that outlives a password reset, to sign code or to stand in for a server. A certificate without usage has the shape of a subordinate CA certificate: its holder can issue certificates only when the template also makes it a CA certificate (the flag `CT_FLAG_IS_CA`, 0x80, in the `flags` attribute, which asks the requester for a CA certificate with the Basic Constraints extension: MS-CRTD 2.4, MS-WCCE). The test does not read that flag, and reports the template either way. A certificate of that kind is only trusted for logon if the issuing CA is in `NTAuthCertificates`, which the CA of a default forest is.

The severity is High. The weakness gives lasting access and, when the template also makes the certificate a CA certificate, a way to forge certificates, but not by itself the name of another user: that is ESC1 (ANSSI-AD-003, Critical).

#### Remediation action

- Give the template a precise extended key usage (`certtmpl.msc`, Extensions tab, Application Policies), or unpublish it (`certsrv.msc`, Certificate Templates).
- If it must stay, allow only privileged principals to enroll, or ask for a CA manager's approval (Issuance Requirements tab).
- Do not use a template without usage for anything but a subordinate CA, and then only for its administrators.

#### How the test works

It reads the certificate templates below `CN=Public Key Services,CN=Services` of the Configuration partition, as ANSSI-AD-003 does, and judges a template when all of these hold:

- a CA publishes it (`certificateTemplates` of an enrollment service, for a template where a CA looks for it);
- its extended key usage (`pKIExtendedKeyUsage`) and application policy (`msPKI-Certificate-Application-Policy`) together are empty, or hold Any Purpose (2.5.29.37.0) or Any Application Policy (1.3.6.1.4.1.311.10.12.1, Microsoft: "no restrictions on the applications that can use the certificate"); The usage is the union of `pKIExtendedKeyUsage` and `msPKI-Certificate-Application-Policy`, as CryptoAPI forms the usages of a certificate (MS-WCCE 3.1.2.4.2.2.2.6, note 56). MS-WCCE has the CA add each attribute as its own extension and does not say which one decides for a template of schema version 2 or later, so when the two differ the test can report more than needed, never less.
- the requester does not name the certificate (`msPKI-Certificate-Name-Flag` has neither 0x1 nor 0x10000). A template where the requester does is ESC1: ANSSI-AD-003 reports it, so this test does not report it twice;
- it needs no approval: the enrollment flags do not hold the requests (0x2) and `msPKI-RA-Signature` is 0. The result counts the templates that do, and those that no CA publishes, and does not report them.

Every right to enroll that a principal outside the privileged set holds on such a template is a finding: the enrollment right, all extended rights, or full control. The privileged set is that of ANSSI-AD-003, and so are the rules for a right that may be legitimate (it is listed, and the test does not pass), for deny entries and for conditions.

What a default Windows Server 2022 or 2025 forest returns, from the default templates and their permissions (not yet confirmed in a lab): the test passes. `SubCA`, `CA` and `CrossCA` have no usage, but their subject name flag lets the requester name the certificate ([MS-CRTD] Appendix A, product behavior note 43), so they belong to ANSSI-AD-003, not to this test; ordinary accounts cannot enroll in them (Domain Admins and Enterprise Admins only, not confirmed in a lab), so 003 passes too. No other default template has Any Purpose or no usage. A new enterprise CA publishes a set of default templates (Microsoft documents it for Windows Server 2008, [Certificate Templates Overview](https://learn.microsoft.com/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc730826(v=ws.10)); for Windows Server 2022 and 2025 it is not documented, and the set used here, which adds Domain Controller Authentication, is taken from the listing of a later CA: not confirmed in a lab).

The test does not pass on data it could not read:

- A template whose name flags, permissions or class were not returned is not assessed, and neither is one that a CA publishes but that was not found. The result names them.
- In List Object mode (third character of `dSHeuristics` is 1), an object can be hidden without a trace. The test does not pass then, unless it finds a right.
- A template whose owner, permissions or class were not returned is not assessed, whatever its kind.
- The directory omits an attribute that the identity may not read, so one hidden attribute looks like one that is not set: the test cannot tell them apart, and says so in the result. A template that returned none of the attributes that every template of Windows has (`revision`, `flags`, `pKIDefaultKeySpec`, `msPKI-Template-Schema-Version`, the name flags, the usage), whatever its kind, is not assessed, as one that hides its class (the schema makes none of these mandatory, so the test only notices an object whose attributes are hidden as a whole). The same holds for a CA that returned neither `certificateTemplates` nor `dNSHostName`: the list of CAs is open. A CA that returned `dNSHostName` but no `certificateTemplates` publishes none, or the identity may not read the list, and the result says so. When a template that an ordinary account could enroll in, or an unread template, was left out only because it counts as unpublished, the test does not pass: it names up to ten of them and says that a CA returned no list, so they may be published. A finding on a template that another CA publishes still fails.
- A template that could not be read but that no CA publishes, by its name and its place below `CN=Certificate Templates`, is only counted, as a readable template that no CA publishes is: it can issue no certificate. The result says that these were not read. One that a CA publishes, or whose name does not tell, keeps the test open. This holds only while the list of CAs is complete: when it is open (see below), the test stays open too.
- It passes, and says so, when no CA was found: the container `CN=Enrollment Services` came back with its class and holds no enrollment service. Nothing is issued then, so no template matters. When the container was not returned or hides its class, or an object below it hides its class, the list of CAs was not read and the test does not pass. A CA that a deny on List Contents hides from the identity that reads cannot be noticed, even when the container is readable.
- It is skipped when a search fails, and the result gives the error. The certificates of the CAs are not needed for the verdict.

Some things are not checked:

- who may request certificates from the CA itself (the CA's own permissions), and the CA's other settings;
- the rights to change a template (ANSSI-AD-002).

A certificate for any purpose can also be used as an enrollment agent certificate for version 1 templates (SpecterOps, 2022, [Certificates and Pwnage and Patches, Oh My!](https://specterops.io/blog/2022/11/09/certificates-and-pwnage-and-patches-oh-my/)). This test reports it once, here: check 105 leaves such templates to it.

#### Related links

- [SpecterOps: Certified Pre-Owned (ESC2)](https://specterops.io/blog/2021/06/17/certified-pre-owned/)
- [SpecterOps: Certificates and Pwnage and Patches, Oh My!](https://specterops.io/blog/2022/11/09/certificates-and-pwnage-and-patches-oh-my/)
- [Microsoft: MS-CRTD, msPKI-Certificate-Name-Flag](https://learn.microsoft.com/openspecs/windows_protocols/ms-crtd/1192823c-d839-4bc3-9b6b-fa8c53507ae1)
- [Microsoft: Manage certificate templates](https://learn.microsoft.com/windows-server/identity/ad-cs/manage-certificate-templates)

<!--- Results --->

%TestResult%
