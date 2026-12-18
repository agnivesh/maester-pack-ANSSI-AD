This test checks that ordinary accounts cannot get a certificate that lets them request certificates in the name of other users.

This check is not part of the ANSSI checklist. SpecterOps described it in June 2021 as ESC3 ("Certified Pre-Owned"): a certificate with the Certificate Request Agent usage (also called enrollment agent) is meant for staff who enroll for users, for example to issue smart cards. Whoever holds one can co-sign a request for any version 1 template, and for any later template that asks for an enrollment agent, in the name of any user. The User and Machine templates are version 1 and log on to Windows, so the holder can get a logon certificate for an administrator.

The severity is High. The result of this test is a possibility, not a proof: the CA can restrict which agents may enroll for which users and templates, and that setting is in the registry of the CA (enrollment agent restrictions), which the directory does not show. By default, there is no restriction.

#### Remediation action

- Let only the staff who issue certificates on behalf of others enroll in the template, in a group of its own, and not ordinary accounts.
- Restrict the enrollment agents on every CA that publishes such a template (`certsrv.msc`, Properties, Enrollment Agents tab): the agents, the templates and the users or groups they may enroll for.
- Ask for a CA manager's approval for the requests of the template (Issuance Requirements tab), or unpublish it if nobody needs it.

#### How the test works

It reads the certificate templates below `CN=Public Key Services,CN=Services` of the Configuration partition, as ANSSI-AD-003 does, and judges a template when all of these hold:

- a CA publishes it (`certificateTemplates` of an enrollment service, for a template where a CA looks for it);
- its extended key usage (`pKIExtendedKeyUsage`) or application policy (`msPKI-Certificate-Application-Policy`) holds Certificate Request Agent (1.3.6.1.4.1.311.20.2.1). Whether the requester names the certificate does not matter; The usage is the union of `pKIExtendedKeyUsage` and `msPKI-Certificate-Application-Policy`, as CryptoAPI forms the usages of a certificate (MS-WCCE 3.1.2.4.2.2.2.6, note 56). MS-WCCE has the CA add each attribute as its own extension and does not say which one decides for a template of schema version 2 or later, so when the two differ the test can report more than needed, never less.
- it needs no approval: the enrollment flags do not hold the requests (0x2) and `msPKI-RA-Signature` is 0. The result counts the templates that do, and those that no CA publishes, and does not report them.

Every right to enroll that a principal outside the privileged set holds on such a template is a finding: the enrollment right, all extended rights, or full control. A group that only issues certificates for others is a finding too: the test cannot see the restrictions of the CA, so it reports the possibility, and the restrictions are the way to lower the risk. The privileged set is that of ANSSI-AD-003, and so are the rules for a right that may be legitimate (it is listed, and the test does not pass), for deny entries and for conditions.

What a default Windows Server 2022 or 2025 forest returns, from the default templates and their permissions (not yet confirmed in a lab): the test passes. The templates with this usage (`EnrollmentAgent`, `EnrollmentAgentOffline`, `MachineEnrollmentAgent` and `CEPEncryption`) can be enrolled in by Domain Admins and Enterprise Admins only, and a CA does not publish them until an administrator does. A new enterprise CA publishes a set of default templates (Microsoft documents it for Windows Server 2008, [Certificate Templates Overview](https://learn.microsoft.com/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc730826(v=ws.10)); for Windows Server 2022 and 2025 it is not documented, and the set used here, which adds Domain Controller Authentication, is taken from the listing of a later CA: not confirmed in a lab).

The test does not pass on data it could not read:

- A template whose owner, permissions or class were not returned is not assessed, whatever its kind, since an object that hides its class can hide its usage too. Neither is one that a CA publishes but that was not found. A usage attribute that the identity may not read looks like one that is not set: the directory omits it. The result names them.
- The directory omits an attribute that the identity may not read, so one hidden attribute looks like one that is not set: the test cannot tell them apart, and says so in the result. A template that returned none of the attributes that every template of Windows has (`revision`, `flags`, `pKIDefaultKeySpec`, `msPKI-Template-Schema-Version`, the name flags, the usage), whatever its kind, is not assessed, as one that hides its class (the schema makes none of these mandatory, so the test only notices an object whose attributes are hidden as a whole). The same holds for a CA that returned neither `certificateTemplates` nor `dNSHostName`: the list of CAs is open. A CA that returned `dNSHostName` but no `certificateTemplates` publishes none, or the identity may not read the list, and the result says so. When a template that an ordinary account could enroll in, or an unread template, was left out only because it counts as unpublished, the test does not pass: it names up to ten of them and says that a CA returned no list, so they may be published. A finding on a template that another CA publishes still fails.
- A template that could not be read but that no CA publishes, by its name and its place below `CN=Certificate Templates`, is only counted, as a readable template that no CA publishes is: it can issue no certificate. The result says that these were not read. One that a CA publishes, or whose name does not tell, keeps the test open. This holds only while the list of CAs is complete: when it is open (see below), the test stays open too.
- In List Object mode (third character of `dSHeuristics` is 1), an object can be hidden without a trace. The test does not pass then, unless it finds a right.
- A template that also holds Any Purpose or Any Application Policy (1.3.6.1.4.1.311.10.12.1) is left to check 104, which reports a template for any purpose once: such a certificate can be used as an enrollment agent certificate for version 1 templates too (SpecterOps, 2022).
- It passes, and says so, when no CA was found: the container `CN=Enrollment Services` came back with its class and holds no enrollment service. Nothing is issued then, so no template matters. When the container was not returned or hides its class, or an object below it hides its class, the list of CAs was not read and the test does not pass. A CA that a deny on List Contents hides from the identity that reads cannot be noticed, even when the container is readable.
- It is skipped when a search fails, and the result gives the error.

Some things are not checked:

- the enrollment agent restrictions of the CA, and who may request certificates from the CA itself;
- whether a template exists that an agent could use (a version 1 template, or one that asks for an enrollment agent);
- the rights to change a template (ANSSI-AD-002).

#### Related links

- [SpecterOps: Certified Pre-Owned (ESC3)](https://specterops.io/blog/2021/06/17/certified-pre-owned/)
- [SpecterOps: Certificates and Pwnage and Patches, Oh My!](https://specterops.io/blog/2022/11/09/certificates-and-pwnage-and-patches-oh-my/)
- [Microsoft: Manage certificate templates](https://learn.microsoft.com/windows-server/identity/ad-cs/manage-certificate-templates)

<!--- Results --->

%TestResult%
