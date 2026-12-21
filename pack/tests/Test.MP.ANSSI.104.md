This test checks that non-privileged principals cannot enroll in published certificate templates with no extended key usage or Any Purpose EKU (ADCS ESC2).

This check is not part of the ANSSI checklist.

#### Why this matters

A published certificate template with no EKU restrictions (or Any Purpose / Any Application Policy) yields a certificate valid for any purpose, including client authentication (persistent access that survives password resets), code signing, server authentication, or acting as an enrollment agent for schema version 1 templates. If the template also sets `CT_FLAG_IS_CA` (`0x80` in `flags`), the issued certificate acts as a subordinate CA certificate capable of signing arbitrary certificates.

#### Remediation

1. Assign a specific extended key usage to the template on the Extensions tab (Application Policies) in `certtmpl.msc`, or unpublish the template in `certsrv.msc`.
2. If the template must remain published, restrict enrollment to privileged principals only or require CA manager approval on the Issuance Requirements tab.
3. Reserve unrestricted templates solely for subordinate CAs, and restrict enrollment to CA administrators.

#### Scope and notes

- **Severity:** High. ESC1 templates (where the requester also supplies the subject name) are Critical and reported by ANSSI-AD-003 instead.
- **Template criteria:** Evaluates published templates needing no approval (`msPKI-Enrollment-Flag` lacks `0x2`, `msPKI-RA-Signature` is `0`) whose `msPKI-Certificate-Name-Flag` has neither `0x1` nor `0x10000`, and whose union of `pKIExtendedKeyUsage` and `msPKI-Certificate-Application-Policy` is empty or contains Any Purpose (`2.5.29.37.0`) or Any Application Policy (`1.3.6.1.4.1.311.10.12.1`). Reports Enroll, All Extended Rights, or Full Control held by non-privileged principals (using the same privileged set as ANSSI-AD-003). Does not inspect `CT_FLAG_IS_CA` (`0x80`); logon trust requires the issuing CA to be in `NTAuthCertificates`.
- **Sibling boundaries:** ESC1 templates are handled by ANSSI-AD-003; template modification rights by ANSSI-AD-002; ESC3 enrollment agent templates with Any Purpose are reported here (105 defers to 104). CA-level permissions and settings are not checked.
- **Lab-verification caveat:** Default Windows Server 2022/2025 behavior (`SubCA`, `CA`, and `CrossCA` have no usage but allow enrollee-supplied names, so they fall under ANSSI-AD-003) and the default published template list are not yet confirmed in a lab.
- **Skip / not-pass conditions:** Does not pass if templates or CAs hide their class, permissions, or key attributes, if a CA returns no `certificateTemplates` while an enrollable/unread template is unpublished, or if List Object mode is enabled or unreadable. Passes if `CN=Enrollment Services` is readable and empty; skips on search failure. See [Methodology](../METHODOLOGY.md) for LDAP fallback and privileged group resolution.

#### References

- [SpecterOps: Certified Pre-Owned (ESC2)](https://specterops.io/blog/2021/06/17/certified-pre-owned/)
- [SpecterOps: Certificates and Pwnage and Patches, Oh My!](https://specterops.io/blog/2022/11/09/certificates-and-pwnage-and-patches-oh-my/)
- [Microsoft Learn: MS-CRTD, msPKI-Certificate-Name-Flag](https://learn.microsoft.com/openspecs/windows_protocols/ms-crtd/1192823c-d839-4bc3-9b6b-fa8c53507ae1)
- [Microsoft Learn: Manage certificate templates](https://learn.microsoft.com/windows-server/identity/ad-cs/manage-certificate-templates)

<!--- Results --->

%TestResult%
