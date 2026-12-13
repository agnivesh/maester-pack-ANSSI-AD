This test checks the certificates that Active Directory publishes to every computer of the forest for weak keys and signatures.

Certification authority certificates stored in the configuration partition (the root CA store, the AIA objects, the NTAuth store and the enrollment services) are trusted by every domain member, and those in the NTAuth store are trusted to issue certificates for smart card and domain controller logon. If such a certificate has a key that can be broken or a signature that can be forged, an attacker can make certificates that the whole forest accepts, and log on as anyone.

#### Severity levels

| Condition | ANSSI level | Maester severity |
| --- | --- | --- |
| A DSA key, an RSA key under 1024 bits, or an RSA key with the ROCA weakness (CVE-2017-15361), whose private key can be computed from the public key | 1 | Critical |
| A certificate that cannot be parsed | 2 | High |
| An RSA key under 2048 bits, an RSA public exponent under 65537, or a signature hash other than SHA-2 or SHA-3 (for example MD5 or SHA-1) | 3 | Medium |

A passing result is reported with the most severe level the test can raise, Critical.

#### Remediation action

For a certificate authority that is still in use, revoke the weak certificate, issue a new one with an RSA key of at least 2048 bits (or an elliptic curve key), a public exponent of at least 65537 and a SHA-2 signature, from an up-to-date library, then reissue the certificates it signed. Remove expired certificates and those of authorities that are no longer used from the containers listed in the results, with the Enterprise PKI console (`pkiview.msc`, Manage AD Containers) or, for the NTAuth store, with:

```
certutil -viewdelstore "ldap:///CN=NTAuthCertificates,CN=Public Key Services,CN=Services,CN=Configuration,DC=contoso,DC=com?cACertificate?base?objectclass=certificationAuthority"
```

Back up each object before you change it: a certificate that is still needed to validate issued certificates breaks those certificates once removed.

#### How the test works

Maester does not collect these certificates, so the pack reads them itself with two read-only LDAP
searches, attributes `objectClass` and `cACertificate`, the latter read as bytes:

- filter `(|(objectClass=certificationAuthority)(objectClass=pKIEnrollmentService))` under the
  Services container of the configuration partition (the root CAs, AIA objects, the NTAuth store and
  the enrollment services);
- filter `(objectClass=*)` under its `CN=Public Key Services`, where Windows keeps the CA certificates.
  Active Directory treats a value the identity cannot read as absent, in the filter too (MS-ADTS
  3.1.1.4.3), so the first search misses an object that hides its class, while `(objectClass=*)` is
  true for every object. An object that hides its class but shows a `cACertificate` value is judged
  like the others.

Each
certificate is checked, expired ones included, with the .NET certificate and DER classes, which
work on every platform:

- the key type: a DSA key is level 1;
- for an RSA key, the key length, the public exponent and the ROCA fingerprint (the published test
  of the researchers who found the weakness, written into the pack);
- the signature algorithm, including the hash named in the parameters of an RSASSA-PSS signature
  (SHA-1 when none is named, as RFC 4055 says).

A value that is not a certificate in DER, or whose RSA key is not valid DER, is reported as a
certificate that cannot be parsed, with the parse error. The key and the signature are judged apart:
when one cannot be read (for example RSASSA-PSS parameters on a certificate with a DSA key), the
weaknesses of the other are kept and the error is added, so the most severe level stays. A value of
one byte or none is not judged and not counted: `cACertificate` is mandatory on the NTAuth store and
the AIA and root CA objects, so a store whose last certificate was removed keeps a one-byte
placeholder. A certificate found in several places is listed once per place. Elliptic curve keys are
only judged by their signature.

The search uses the same domain controller and the same TLS mode as Maester's connection, and binds
with no credential, as the identity that runs Maester. The result names that identity. When Maester
was given a credential, the pack cannot use it: it reads as the identity that runs Maester, whose
read access can differ, and the result says so.

Some things are not checked:

- certificates held in other attributes, such as the user certificates of accounts and the key
  recovery agent certificates;
- the certificates installed on the CA servers themselves, and certificates spread through Group
  Policy;
- whether a certificate is revoked.

If the search fails, or the RootDSE does not name the configuration partition, the test is skipped
and gives the error or the reason.

An object of either class returned without `cACertificate` is not assessed. When no weak
certificate is found and such objects exist, the test is skipped; when a weak certificate is found
anyway, the test fails. In both cases the result gives their number, with the enrollment services
counted apart:

- `certificationAuthority` (root CAs, AIA objects, the NTAuth store): the attribute is mandatory,
  so the identity cannot read the value. Run Maester as an identity that can read it.
- `pKIEnrollmentService`: the attribute is optional in the schema, but Microsoft describes the
  class as the certificate server that can process certificate requests and issue certificates, and
  its default security descriptor lets Authenticated Users read it. A missing value is therefore
  more likely hidden than unset. Run Maester as an identity that can read it, or, when the
  certification authority no longer exists, remove the leftover object (see the decommissioning
  article below).

Two more cases prevent a pass. The test is skipped when no weak certificate is found; when one is
found anyway, it fails and gives them in the result:

- An object below `CN=Public Key Services` that hides its class and has no readable `cACertificate` may
  hold a CA certificate. It is counted, not judged.
- A search finds every object of a container on which the identity has the List Contents right. In
  List Object mode (third character of `dSHeuristics` is 1, which is not the default), whoever
  controls an object can hide it from an identity without that right, and nothing shows that it is
  missing. The mode is unknown when Maester did not return the configuration, which prevents a pass
  too. When `dSHeuristics` returns no value, as by default, the result says so: an attribute
  that is not readable looks the same.

Limit: an object that hides its class in another place below `CN=Services` goes unnoticed. So does one
below `CN=Certificate Templates` without a readable `cACertificate`: administrators often remove the
read right of ordinary accounts on a template. Windows does not look for CA certificates in these
places. The result states this limit.

A forest without any certificate in these containers (no certification authority was ever
published) passes, and the result says how many certificates were read.

Each row of the result table starts with the domain that holds the object, read from its
distinguished name.

#### Related links

- [ANSSI Active Directory checkpoints: Weak or vulnerable certificates](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_certificates_vuln)
- [Microsoft Learn: Monitor AD CS publication health with Enterprise PKI](https://learn.microsoft.com/windows-server/identity/ad-cs/monitor-ad-cs-health-enterprise-pki)
- [Microsoft Learn: Decommission an enterprise CA and remove its objects](https://learn.microsoft.com/troubleshoot/windows-server/certificates-and-public-key-infrastructure-pki/decommission-enterprise-certification-authority-and-remove-objects)
- [Microsoft Learn: PKI-Enrollment-Service class](https://learn.microsoft.com/windows/win32/adschema/c-pkienrollmentservice)
- [Microsoft Learn: MS-ADTS, Access Checks](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/8271b44d-a755-4872-a762-1ac57152099d)
- [Microsoft Learn: MS-ADTS, Checking Object Visibility](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/4a7705f7-c61e-4020-86a7-41a44fb233e5)
- [ROCA detection tools and research (crocs-muni/roca)](https://github.com/crocs-muni/roca)

<!--- Results --->

%TestResult%
