This test checks that non-privileged principals cannot gain group permissions by enrolling in a certificate template whose issuance policy is linked to a group (ADCS ESC13).

This check is not part of the ANSSI checklist.

#### Why this matters

An issuance policy OID in Active Directory can be linked to a group via `msDS-OIDToGroupLink` (Authentication Mechanism Assurance). When a user authenticates with a certificate carrying that issuance policy, the domain controller adds the linked group's SID to their access token even though they are not a member. Any non-privileged principal who can enroll in a published logon template carrying that policy effectively inherits the group's privileges.

#### Remediation

1. If Authentication Mechanism Assurance is not needed, clear `msDS-OIDToGroupLink` on the corresponding OID object under `CN=OID,CN=Public Key Services`.
2. Otherwise, restrict enrollment on the template's Security tab in `certtmpl.msc` to only the intended principals, or require CA manager approval on the Issuance Requirements tab.
3. Ensure the linked group holds no more permissions than the certificate is intended to grant.

#### Scope and notes

- **Severity:** High. Result indicates whether the linked group is in the privileged set, non-privileged, or uncollected (e.g., another domain), and whether a CA in `NTAuthCertificates` publishes the template.
- **Template criteria:** Evaluates published templates where `msPKI-Certificate-Policy` references an `msPKI-Enterprise-Oid` with `msDS-OIDToGroupLink`, no manager approval or RA signature is required (`msPKI-Enrollment-Flag` lacks `0x2` and `msPKI-RA-Signature` is `0`), and the union of `pKIExtendedKeyUsage` and `msPKI-Certificate-Application-Policy` allows logon (or both are empty), as in ANSSI-AD-003.
- **AMA group-scope caveat:** Microsoft requires a universal security group with no members for `msDS-OIDToGroupLink`; whether a non-universal or distribution group link takes effect is unverified, so it remains a finding with a scope/type note. Group membership is not checked.
- **Lab-verification caveat:** Default Windows Server 2022/2025 behavior and whether all default OID objects return `msPKI-Cert-Template-OID` are not yet confirmed in a lab; the default published template list is inferred from later CAs and not confirmed in a lab.
- **Not checked:** Permissions to modify OID objects, `msDS-OIDToGroupLink`, or the linked groups; CA-level request permissions; permissions held by the linked group.
- **Skip / not-pass conditions:**
  - *Unread attributes & unlinked policies:* An attribute omitted because the identity cannot read it is treated as unset; an issuance policy OID not found under `CN=OID` is treated as unlinked (matching DC behavior).
  - *Does not pass (skips if no finding; fails with counts if a finding exists):* When `CN=Enrollment Services` is missing or hides its class, when templates/CAs/OIDs (excluding the `CN=OID` container itself) hide their class, permissions, or key attributes (such as `msPKI-Cert-Template-OID` or non-DN `msDS-OIDToGroupLink`), when a CA returns an open/empty `certificateTemplates` list while an enrollable or unread template is unpublished, or when List Object mode (`dSHeuristics` 3rd char = `1`) is enabled or the Configuration partition is not returned (absent `dSHeuristics` passes with a note).
  - *Pass / skip:* Passes if `CN=Enrollment Services` is readable with its class and empty (or no matching template is enrollable); skips on search failure or ambiguous-only group findings. See [Methodology](../METHODOLOGY.md) for LDAP fallback and privileged group resolution.

#### References

- [SpecterOps: ADCS ESC13 Abuse Technique](https://specterops.io/blog/2024/02/14/adcs-esc13-abuse-technique/)
- [Microsoft Learn: ms-DS-OIDToGroup-Link attribute](https://learn.microsoft.com/windows/win32/adschema/a-msds-oidtogrouplink)
- [Microsoft Learn: Credential Guard, additional mitigations (authentication mechanism assurance)](https://learn.microsoft.com/windows/security/identity-protection/credential-guard/additional-mitigations)
- [PKI Solutions: Object identifiers in PKI](https://www.pkisolutions.com/object-identifiers-oid-in-pki/)

<!--- Results --->

%TestResult%
