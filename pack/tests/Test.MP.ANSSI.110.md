This test checks that non-privileged principals cannot enroll in published schema version 1 certificate templates that allow the requester to supply a subject or subject alternative name (ADCS ESC15 / EKUwu, CVE-2024-49019).

This check is not part of the ANSSI checklist.

#### Why this matters

Schema version 1 templates such as `WebServer` allow the requester to supply the certificate's subject name, enabling impersonation of internal servers if non-privileged accounts can enroll. On CAs missing the November 2024 security update (CVE-2024-49019), a requester can also inject arbitrary application policies/EKUs into a version 1 template request, turning it into a logon certificate for any domain user, including administrators.

#### Remediation

1. Install the November 2024 (or later) security updates on every Active Directory Certificate Services server.
2. Remove enrollment permissions for non-privileged principals on the template's Security tab in `certtmpl.msc`, granting enrollment only to the administrators of servers that require those certificates.
3. Unpublish unused version 1 templates in `certsrv.msc`.
4. If broader enrollment is required, duplicate the template (upgrading it to schema version 2 or later) and require CA manager approval on the Issuance Requirements tab.

#### Scope and notes

- **Severity:** High. Active Directory does not expose CA patch levels, so the test cannot verify whether CVE-2024-49019 EKU injection is patched; broad enrollment on a v1 enrollee-supplied-subject template is reported regardless.
- **Template criteria:** Evaluates published templates needing no approval (`msPKI-Enrollment-Flag` lacks `0x2`, `msPKI-RA-Signature` is `0`) where `msPKI-Template-Schema-Version` is `1` or missing (treated as v1 per MS-WCCE) and `msPKI-Certificate-Name-Flag` has `0x1` (`CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`) or `0x10000` (`CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT_ALT_NAME`). Reports Enroll, All Extended Rights, or Full Control held by non-privileged principals (using the same privileged set as ANSSI-AD-003).
- **Sibling boundaries:** Logon or no-usage templates are reported by ANSSI-AD-003; enrollment agent templates by check 105. Does not check CA patch status, v2+ non-logon templates with enrollee-supplied names, or CA-level permissions.
- **Skip / not-pass conditions:** Inherits the unreadable template/CA and List Object mode rules from check 104. Because unreadable attributes are omitted by AD, a v2+ template whose `msPKI-Template-Schema-Version` is hidden is evaluated as version 1. See [Methodology](../METHODOLOGY.md) for LDAP fallback and privileged group resolution.

#### References

- [Microsoft MSRC: CVE-2024-49019, Active Directory Certificate Services elevation of privilege](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-49019)
- [TrustedSec: EKUwu, not just another AD CS ESC](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc)
- [Microsoft Learn: MS-CRTD, msPKI-Template-Schema-Version](https://learn.microsoft.com/openspecs/windows_protocols/ms-crtd/bf5bd40c-0d4d-44bd-870e-8a6bdea3ca88)
- [Microsoft Learn: MS-WCCE, Verify Certificate Template Version](https://learn.microsoft.com/openspecs/windows_protocols/ms-wcce/ced1442c-7bab-463f-aa6a-616085be36c7)

<!--- Results --->

%TestResult%
