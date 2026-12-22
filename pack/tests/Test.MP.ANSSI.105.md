This test checks that non-privileged principals cannot enroll in published certificate templates with the Certificate Request Agent EKU (ADCS ESC3).

This check is not part of the ANSSI checklist.

#### Why this matters

A certificate with the Certificate Request Agent (enrollment agent) EKU (`1.3.6.1.4.1.311.20.2.1`) allows its holder to co-sign certificate requests on behalf of any other user for any schema version 1 template (such as `User` or `Machine`) or any later template configured to require an enrollment agent signature. Unless CA-level enrollment agent restrictions are configured, an attacker with this certificate can obtain a logon certificate for a domain administrator.

#### Remediation

1. Restrict enrollment on the template's Security tab in `certtmpl.msc` to a dedicated group of authorized enrollment agents rather than broad or non-privileged groups.
2. Configure Enrollment Agent Restrictions on every CA publishing the template (`certsrv.msc` -> Properties -> Enrollment Agents tab) to limit which agents can enroll for which templates and target users/groups.
3. Require CA manager approval on the Issuance Requirements tab, or unpublish the template if unused.

#### Scope and notes

- **Severity:** High. Findings represent a potential exposure because CA-level enrollment agent restrictions are stored in the CA registry and are not visible in Active Directory (by default, no restrictions exist).
- **Template criteria:** Evaluates published templates needing no approval (`msPKI-Enrollment-Flag` lacks `0x2`, `msPKI-RA-Signature` is `0`) where the union of `pKIExtendedKeyUsage` and `msPKI-Certificate-Application-Policy` contains Certificate Request Agent (`1.3.6.1.4.1.311.20.2.1`), regardless of subject name flags. Reports Enroll, All Extended Rights, or Full Control held by non-privileged principals (using the same privileged set as ANSSI-AD-003); even a dedicated group that only issues certificates for others is reported because CA-level enrollment agent restrictions are not visible in Active Directory.
- **Sibling boundaries:** Templates that also carry Any Purpose or Any Application Policy (`1.3.6.1.4.1.311.10.12.1`) are left to check 104—except when they also allow requester-supplied subjects, in which case both 105 and 104 exclude them and ANSSI-AD-003 assesses them instead. Template modification rights are checked by ANSSI-AD-002. CA-level permissions, CA enrollment agent restrictions, and whether target v1/RA-signature templates exist are not checked.
- **Lab-verification caveat:** Default Windows Server 2022/2025 behavior (`EnrollmentAgent`, `EnrollmentAgentOffline`, `MachineEnrollmentAgent`, and `CEPEncryption` are unpublished by default and restricted to Domain/Enterprise Admins) and the default published template list are not yet confirmed in a lab.
- **Skip / not-pass conditions:** Does not pass if templates or CAs hide their class or permissions, if a CA returns no `certificateTemplates` while an enrollable/unread template is unpublished, or if List Object mode (`dSHeuristics` 3rd char = `1`) is enabled or the Configuration partition is not returned (an unreadable `dSHeuristics` value when Configuration data is present looks absent and only adds a note, so the check can still pass). Note that if Certificate Request Agent is hidden in one usage attribute (`pKIExtendedKeyUsage` or `msPKI-Certificate-Application-Policy`) while the other returns a non-matching usage, the template is excluded and the check can pass without marking the missing attribute as a problem. Passes if `CN=Enrollment Services` is readable and empty; skips on search failure. See [Methodology](../METHODOLOGY.md) for LDAP fallback and privileged group resolution.

#### References

- [SpecterOps: Certified Pre-Owned (ESC3)](https://specterops.io/blog/2021/06/17/certified-pre-owned/)
- [SpecterOps: Certificates and Pwnage and Patches, Oh My!](https://specterops.io/blog/2022/11/09/certificates-and-pwnage-and-patches-oh-my/)
- [Microsoft Learn: Manage certificate templates](https://learn.microsoft.com/windows-server/identity/ad-cs/manage-certificate-templates)

<!--- Results --->

%TestResult%
