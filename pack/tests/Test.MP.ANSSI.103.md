This test checks that ordinary accounts cannot get the rights of a group by enrolling in a certificate template.

This check is not part of the ANSSI checklist. Jonas Bülow Knudsen of SpecterOps described it in February 2024 as ESC13. An issuance policy of a certificate template can be linked to a group (`msDS-OIDToGroupLink`, "authentication mechanism assurance", available since Windows Server 2008 R2). When someone logs on with a certificate that carries such a policy, the domain controller adds the group to their access token, although they are not a member. Whoever may enroll in the template therefore gets the rights of the group.

The severity is High. A finding gives the rights of a group, which can be anything from none to administrator rights: the result names the group and says whether it is in the privileged set, which makes the finding worse.

#### Remediation action

- Remove the link of the issuance policy to the group (`msDS-OIDToGroupLink` of the object in `CN=OID,CN=Public Key Services`) if nobody needs it.
- Otherwise allow only the principals who should get the rights of the group to enroll in the template (`certtmpl.msc`, Security tab), or ask for a CA manager's approval (Issuance Requirements tab).
- Give the group no more rights than the certificate should give.

#### How the test works

It reads the certificate templates and the OID objects (class `msPKI-Enterprise-Oid`) below `CN=Public Key Services,CN=Services` of the Configuration partition. An OID object that names a group in `msDS-OIDToGroupLink` links the policy in its `msPKI-Cert-Template-OID` to that group. The test judges a template when all of these hold, as SpecterOps' article lists them:

- a CA publishes it (`certificateTemplates` of an enrollment service, for a template where a CA looks for it);
- one of its issuance policies (`msPKI-Certificate-Policy`) is linked to a group;
- its certificates can be used to log on (Any Application Policy, 1.3.6.1.4.1.311.10.12.1, counts as Any Purpose): its extended key usage (`pKIExtendedKeyUsage`) and application policy (`msPKI-Certificate-Application-Policy`) together are empty, or hold Client Authentication, PKINIT Client Authentication, Smart Card Logon or Any Purpose (as ANSSI-AD-003 judges it). The usage is the union of `pKIExtendedKeyUsage` and `msPKI-Certificate-Application-Policy`, as CryptoAPI forms the usages of a certificate (MS-WCCE 3.1.2.4.2.2.2.6, note 56). MS-WCCE has the CA add each attribute as its own extension and does not say which one decides for a template of schema version 2 or later, so when the two differ the test can report more than needed, never less.
- it needs no approval: the enrollment flags do not hold the requests (0x2) and `msPKI-RA-Signature` is 0. The result counts the templates that do, and those that no CA publishes, and does not report them.

Every right to enroll that a principal outside the privileged set holds on such a template is a finding: the enrollment right, all extended rights, or full control. The privileged set is that of ANSSI-AD-003, and so are the rules for a right that may be legitimate (it is listed, and the test does not pass), for deny entries and for conditions. The result says, for each group, whether it is in the privileged set (a group can be empty and still be a member of a privileged group), whether it is not, or that it is not among the collected groups, for example when it belongs to another domain: its rights are then not known. It also says which of the templates a CA trusted for logon publishes, so that the attack works today. Microsoft's guide to authentication mechanism assurance demands a security group of universal scope without members for a link, and its `get-IssuancePolicy.ps1` script reports a link to any other group as an error; SpecterOps adds that Active Directory checks this when the link is set and when a member is added. Whether a link to a group that breaks this has an effect is not documented, and it was not verified, so the template stays a finding: the result names the scope of a collected group that is not universal, or a distribution group when the scope was read, and says that the link may have no effect. When the scope was not read, it says so instead. Whether the group has members is not checked.

What a default Windows Server 2022 or 2025 forest returns (not yet confirmed in a lab): the test passes: no default template has an issuance policy that is linked, and the OID objects of Windows have no link. Whether every default OID object returns its `msPKI-Cert-Template-OID` is also not confirmed in a lab: one that does not is reported as not assessed. A new enterprise CA publishes a set of default templates (Microsoft documents it for Windows Server 2008, [Certificate Templates Overview](https://learn.microsoft.com/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc730826(v=ws.10)); for Windows Server 2022 and 2025 it is not documented, and the set used here, which adds Domain Controller Authentication, is taken from the listing of a later CA: not confirmed in a lab).

The test does not pass on data it could not read:

- A template whose owner, permissions or class were not returned is not assessed, whatever its kind, since an object that hides its class can hide its issuance policies too. Neither is one that a CA publishes but that was not found. A policy attribute that the identity may not read looks like one that is not set: the directory omits it. The result names them.
- The directory omits an attribute that the identity may not read, so one hidden attribute looks like one that is not set: the test cannot tell them apart, and says so in the result. A template that returned none of the attributes that every template of Windows has (`revision`, `flags`, `pKIDefaultKeySpec`, `msPKI-Template-Schema-Version`, the name flags, the usage), whatever its kind, is not assessed, as one that hides its class (the schema makes none of these mandatory, so the test only notices an object whose attributes are hidden as a whole). The same holds for a CA that returned neither `certificateTemplates` nor `dNSHostName`: the list of CAs is open. A CA that returned `dNSHostName` but no `certificateTemplates` publishes none, or the identity may not read the list, and the result says so. When a template that an ordinary account could enroll in, or an unread template, was left out only because it counts as unpublished, the test does not pass: it names up to ten of them and says that a CA returned no list, so they may be published. A finding on a template that another CA publishes still fails.
- A template that could not be read but that no CA publishes, by its name and its place below `CN=Certificate Templates`, is only counted, as a readable template that no CA publishes is: it can issue no certificate. The result says that these were not read. One that a CA publishes, or whose name does not tell, keeps the test open. This holds only while the list of CAs is complete: when it is open (see below), the test stays open too.
- The container `CN=OID` is an object of the same class, but it is not a policy: its `msPKI-Cert-Template-OID` holds the base OID of the forest, which is generated when certificate templates are first added (PKI Solutions), so it can be missing. It is left out when its class was returned and it has no link. The objects below it keep the rules that follow.
- An OID object that hides its class, has no policy OID (`msPKI-Cert-Template-OID`) or has a link that is not a distinguished name may be the one with a link: it is not assessed, and the test does not pass.
- An issuance policy that has no OID object in a container that was read in full is taken as not linked, as a domain controller does (`2.5.29.32.0`, any policy, and the policies of other CAs are such cases). The result names up to three of them. A link that the identity that reads cannot see looks the same: the directory omits an attribute that the identity may not read.
- In List Object mode (third character of `dSHeuristics` is 1), an object can be hidden without a trace. The test does not pass then, unless it finds a right.
- It passes, and says so, when no CA was found: the container `CN=Enrollment Services` came back with its class and holds no enrollment service. Nothing is issued then, so no template matters. When the container was not returned or hides its class, or an object below it hides its class, the list of CAs was not read and the test does not pass. A CA that a deny on List Contents hides from the identity that reads cannot be noticed, even when the container is readable.
- It is skipped when a search fails, and the result gives the error.

Some things are not checked:

- who may change the OID objects, the links and the groups (SpecterOps notes that this prepares the attack);
- who may request certificates from the CA itself;
- the rights of the linked group, and who is a member of it: they are not needed, since the template gives them to its holder.

#### Related links

- [SpecterOps: ADCS ESC13 Abuse Technique](https://specterops.io/blog/2024/02/14/adcs-esc13-abuse-technique/)
- [Microsoft: Authentication Mechanism Assurance for AD DS in Windows Server 2008 R2 Step-by-Step Guide](https://learn.microsoft.com/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/dd378897(v=ws.10))
- [PKI Solutions: Object identifiers in PKI, with the OID container](https://www.pkisolutions.com/object-identifiers-oid-in-pki/)
- [Microsoft: ms-DS-OIDToGroup-Link attribute](https://learn.microsoft.com/windows/win32/adschema/a-msds-oidtogrouplink)
- [Microsoft: Credential Guard, additional mitigations (authentication mechanism assurance)](https://learn.microsoft.com/windows/security/identity-protection/credential-guard/additional-mitigations)

<!--- Results --->

%TestResult%
