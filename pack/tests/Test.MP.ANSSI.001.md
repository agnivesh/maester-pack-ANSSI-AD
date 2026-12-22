This test checks that only privileged principals control Active Directory Certificate Services (ADCS) containers and certification authority (CA) objects under `CN=Public Key Services,CN=Services` in the Configuration partition.

#### Why this matters

Every domain-joined computer in the forest relies on `CN=Public Key Services` to determine which CAs to trust and which may issue authentication certificates. An attacker who gains write access, ownership, or child-object creation rights on these objects can register a rogue CA or publish certificate templates on an enrollment service, issue a certificate for any user or service (including Domain Admins), and authenticate across the forest.

#### Remediation

Remove any non-privileged access control entries (ACEs) listed in the result and restore default permissions on the affected containers and CA objects:

1. Open **ADSI Edit** (`adsiedit.msc`), connect to the **Configuration** naming context, and navigate to `CN=Public Key Services,CN=Services,CN=Configuration,<forest-root-DN>` (or use `ldp.exe`).
2. Remove the non-privileged ACEs and reset any non-privileged object owner to **Administrators** or **Domain Admins**.
3. Remove residual permissions left by an account that originally installed a CA, or by a decommissioned or migrated CA server.
4. On a domain controller, run `net localgroup "Cert Publishers"` (or inspect the group in Active Directory Users and Computers) and verify that it contains only legitimate CA server accounts.
5. If Exchange groups appear in the findings, review the [Exchange shared-permissions guidance](../METHODOLOGY.md#exchange-default-shared-permissions-note) (apply the latest Exchange Cumulative Updates and evaluate Active Directory split permissions).

#### Scope and notes

- **Assessed objects and rights:** Audits containers, CA objects (including `NTAuthCertificates`), `pKIEnrollmentService`, `CN=AIA`, `CN=CDP`, and Key Recovery Agent objects. Reports Critical severity for `GenericAll`, `WriteDacl`, `WriteOwner`, `GenericWrite`, `WriteProperty` on all properties, `cACertificate`, or `certificateTemplates`, `CreateChild`, and non-privileged ownership (excluding inherit-only ACEs on child objects or rights negated by an earlier deny ACE). Certificate templates are audited separately in `MP.ANSSI.002`, and CA certificates in `MP.ANSSI.004`.
- **Cert Publishers and CA server exceptions:** `Cert Publishers` (from the scanned domain and forest root) is expected on `CN=AIA`, `CN=CDP`, their child objects, and CA objects under `CN=Certification Authorities`—never on `pKIEnrollmentService` or `NTAuthCertificates`. A CA server's computer account is expected only on the objects tied to that CA (its enrollment service, AIA, CDP, and matching CA/KRA objects—verified via its enrollment service, shared certificate, and CDP name), never on shared objects such as `NTAuthCertificates` or another CA's objects.
- **Unmatched or cross-domain CA servers:** If a CA server resides in another domain (where Maester does not collect its computer SID), cannot be tied to its CA (for example, after a CA migration), or its certificates cannot be read, potential CA server rights are listed for review and the check does not pass.
- **Child-domain and incomplete-assessment limits:** When scanning a child domain, **Domain Admins** of the scanned domain remain in the privileged principal set, so their rights on `Public Key Services` are not reported. The check reports an incomplete assessment (rather than passing) if `CN=Public Key Services` is missing or empty, if a CA server cannot be tied to its CA (including a missing `CN=AIA` object when a `pKIEnrollmentService` exists), if any PKI objects or security descriptors cannot be read, or if List Object mode (`dSHeuristics`) is enabled.
- **Methodology:** Privileged principal resolution, read-only LDAP collection (including the `Connect-Maester` credential caveat), List Object mode (`dSHeuristics`), and multi-domain forest boundaries are documented in [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Dangerous ACLs expose certificate containers](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_adcs_control)
- [Microsoft: PKI objects in Active Directory](https://learn.microsoft.com/windows-server/identity/ad-cs/monitor-ad-cs-health-enterprise-pki)
- [Microsoft: Migrate a Certification Authority (AIA and CDP permissions)](https://learn.microsoft.com/windows-server/identity/ad-cs/migrate-certification-authority)
- [Microsoft: Event ID 91 — Permissions required by a CA](https://learn.microsoft.com/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc774525(v=ws.10))
- [Microsoft: Certification-Authority class default security descriptor](https://learn.microsoft.com/windows/win32/adschema/c-certificationauthority)
- [Microsoft: Split permissions in Exchange Server](https://learn.microsoft.com/exchange/permissions/split-permissions/split-permissions)

<!--- Results --->

%TestResult%
