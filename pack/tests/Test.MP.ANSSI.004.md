This test checks certification authority (CA) certificates published in Active Directory for weak keys, weak signature algorithms, and ROCA-vulnerable keys.

#### Why this matters

CA certificates stored in the Configuration partition (Root CAs, AIA objects, `NTAuthCertificates`, and Enrollment Services) are trusted by every domain-joined computer, and `NTAuthCertificates` entries are trusted for smart card and domain controller logon. If an attacker can factor a weak RSA/DSA key (such as ROCA, CVE-2017-15361) or forge a weak signature (such as MD5 or SHA-1), they can issue fraudulent certificates trusted across the entire forest and authenticate as any user.

#### Remediation

1. For any active CA with a weak certificate, revoke the weak certificate, renew the CA certificate with a new key pair in the Certification Authority console (`certsrv.msc`: **All Tasks** > **Renew CA Certificate...**) or with `certutil -renewCert` using an up-to-date cryptographic provider (at least 2048-bit RSA with public exponent >= 65537, or an elliptic curve key, signed with SHA-2) so the CA publishes the new certificate to Active Directory, and reissue dependent certificates.
2. Back up each container before modifying it, then remove only the affected expired or decommissioned CA certificates from `Certification Authorities`, `AIA`, `Enrollment Services` (`pKIEnrollmentService`), or `NTAuthCertificates` after confirming that no issued certificates still depend on them for validation, using Enterprise PKI (`pkiview.msc`, Manage AD Containers), ADSI Edit, or for `NTAuthCertificates`:

```cmd
certutil -viewdelstore "ldap:///CN=NTAuthCertificates,CN=Public Key Services,CN=Services,CN=Configuration,DC=contoso,DC=com?cACertificate?base?objectclass=certificationAuthority"
```

#### Scope and notes

- **Severity:** Critical (ANSSI level 1) for DSA keys, RSA keys under 1024 bits, or RSA keys matching the ROCA fingerprint (CVE-2017-15361); High (ANSSI level 2) for unparseable DER certificates; Medium (ANSSI level 3) for RSA keys under 2048 bits, RSA public exponent under 65537, or signature hashes other than SHA-2/SHA-3 (e.g., MD5, SHA-1, or RSASSA-PSS with unspecified/SHA-1 hash).
- **Evaluated scope:** Reads `objectClass` and `cACertificate` (as bytes) under `CN=Services` for `certificationAuthority` and `pKIEnrollmentService`, plus `(objectClass=*)` under `CN=Public Key Services` to catch objects hiding their class. Evaluates expired certificates too; skips 0- or 1-byte placeholders. Elliptic curve keys are judged by signature algorithm only.
- **Not checked:** User certificates, key recovery agent certificates, certificates only on CA servers or deployed via GPO, and certificate revocation status.
- **Access & evaluation caveats:** Uses the pack's LDAP fallback (ignores `Connect-Maester` credentials; see [Methodology](../METHODOLOGY.md)). Each result row starts with the domain extracted from the object's distinguished name.
- **Detection limits:** Objects hiding their class outside `CN=Public Key Services`, or under `CN=Certificate Templates` without a readable `cACertificate`, are not detected; these limits are noted rather than blocking a pass.
- **Skip conditions:** Skips on LDAP search failure, missing Configuration partition, or when no weak certificate is found and `certificationAuthority` / `pKIEnrollmentService` objects lack readable `cACertificate`, objects under `CN=Public Key Services` hide their class without a readable `cACertificate`, or List Object mode is enabled (`dSHeuristics` 3rd char = `1`) or the Configuration partition is not returned (absent `dSHeuristics` passes with a note).
- **Fail & pass conditions:** Fails whenever any weak certificate is found, including the unassessed count if some objects could not be read. Passes if no weak certificate is found and no unreadable objects or List Object gaps exist (including when no CA certificates exist).

#### References

- [ANSSI Active Directory checkpoints: Weak or vulnerable certificates](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_certificates_vuln)
- [Microsoft Learn: Monitor AD CS publication health with Enterprise PKI](https://learn.microsoft.com/windows-server/identity/ad-cs/monitor-ad-cs-health-enterprise-pki)
- [Microsoft Learn: Decommission an enterprise CA and remove its objects](https://learn.microsoft.com/troubleshoot/windows-server/certificates-and-public-key-infrastructure-pki/decommission-enterprise-certification-authority-and-remove-objects)
- [ROCA detection tools and research (crocs-muni/roca)](https://github.com/crocs-muni/roca)

<!--- Results --->

%TestResult%
