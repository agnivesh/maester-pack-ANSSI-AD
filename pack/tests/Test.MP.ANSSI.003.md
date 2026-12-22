This test checks that non-privileged principals cannot enroll in certificate templates that allow the requester to supply a subject name and can be used for authentication (ADCS ESC1).

#### Why this matters

When a certificate template lets the requester specify the subject or subject alternative name (`CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` / `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT_ALT_NAME`) and allows logon (such as Client Authentication or Smart Card Logon), any principal with enrollment rights can request a certificate for a domain administrator and authenticate as that administrator. If `Authenticated Users`, `Domain Users`, or `Domain Computers` can enroll on a published template without manager approval, the entire forest can be compromised immediately.

#### Remediation

ANSSI recommends three options in priority order:

1. If the CA is not used for smart card logon or RADIUS (PEAP, EAP-TLS), remove its certificate from the `NTAuthCertificates` store using `pkiview.msc` or `certutil` (this does not affect TLS server certificates).
2. If the requester does not need to specify the name, configure the template to build the subject name from Active Directory on the Subject Name tab in `certtmpl.msc`.
3. If requester-supplied names are required, restrict enrollment permissions on the Security tab to privileged principals only.

#### Scope and notes

- **Template criteria:** Evaluates templates under `CN=Public Key Services,CN=Services` where `msPKI-Certificate-Name-Flag` has `0x1` or `0x10000` and either `pKIExtendedKeyUsage` or `msPKI-Certificate-Application-Policy` includes Client Authentication, PKINIT Client Authentication, Smart Card Logon, Any Purpose, or Any Application Policy (`1.3.6.1.4.1.311.10.12.1`), or both attributes are empty. Reports Enroll, All Extended Rights, or Full Control held by non-privileged principals.
- **Manager approval & NTAuth:** Templates requiring CA manager approval are still reported as findings (ANSSI does not exclude them), with the result noting which templates are published by a CA in `NTAuthCertificates` without approval (immediately exploitable) versus requiring approval.
- **Sibling boundaries:** Rights to modify templates are checked by ANSSI-AD-002; CA-level enrollment permissions and enrollment agents are not checked.
- **Privileged set & child-domain limits:** Uses the same privileged principal resolution and child-domain/forest-root caveats as ANSSI-AD-002 and [Methodology](../METHODOLOGY.md).
- **Access & evaluation caveats:** Uses the pack's LDAP fallback (ignores `Connect-Maester` credentials; see [Methodology](../METHODOLOGY.md)). Callback/conditional ACEs are evaluated as if met; conditional or non-matching-group Deny ACEs are not subtracted.
- **Skip / not-pass conditions:** If a confirmed right is found, the test still fails and reports the unreadable or unparsed objects. It does not pass (skips when no confirmed right is found) if a template's name flags, permissions, or class are unreadable, if a CA-published template is missing, if List Object mode (`dSHeuristics` 3rd char = `1`) is enabled or the Configuration partition is not returned, or if all findings are ambiguous due to unreadable group memberships (broad built-in groups always fail). An absent `dSHeuristics` value still passes, with a note. Unreadable CA certificates only affect the `NTAuthCertificates` remark. Skips on missing Maester collections, missing RootDSE partitions, or failed LDAP searches.

#### References

- [ANSSI Active Directory checkpoints: Dangerous enrollment permission on authentication certificate templates](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_adcs_template_auth_enroll_with_name)
- [Microsoft Learn: MS-CRTD, msPKI-Certificate-Name-Flag](https://learn.microsoft.com/openspecs/windows_protocols/ms-crtd/1192823c-d839-4bc3-9b6b-fa8c53507ae1)
- [Microsoft Learn: Manage certificate templates](https://learn.microsoft.com/windows-server/identity/ad-cs/manage-certificate-templates)

<!--- Results --->

%TestResult%
