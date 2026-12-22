This test checks that only privileged principals own or hold dangerous permissions on the Key Distribution Service (KDS) master root keys in the Configuration partition.

#### Why this matters

Domain controllers derive the passwords of all Group Managed Service Accounts (gMSAs) from the KDS root keys stored in `CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services,<Configuration>`. An attacker who can read `msKds-RootKeyData` (a Golden gMSA attack) can compute the current and future passwords of every gMSA in the forest offline without leaving traces on domain controllers.

#### Remediation

1. Restore default schema permissions on the affected `CN=Master Root Keys` container or key objects using `dsacls "<DN>" /S /T`.
2. If an unprivileged principal may have read a KDS root key, generate a new root key (`Add-KdsRootKey` using the default effective time, or `Add-KdsRootKey -EffectiveImmediately` in PowerShell), wait for Active Directory replication across all domain controllers (up to 10 hours per Microsoft guidance), and then recreate any gMSAs that depend on the compromised key.
3. Any delegated principal that legitimately requires access here should itself be protected by `AdminSDHolder`.

#### Scope and notes

- **Severity levels:** **Critical** (ANSSI level 1) if a non-privileged principal owns the object or holds Full Control, WriteDACL, WriteOwner, WriteProperty (all), all extended rights, or the control access right on `msKds-RootKeyData`; **High** (ANSSI level 2) for secondary rights such as creating child key objects in the container. A passing result is reported at **Critical**.
- **Evaluation details:** Reads `CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services` and all child objects in the Configuration partition. Checks the confidential-attribute control access right on `msKds-RootKeyData` (including class-level grants per MS-ADTS 5.1.3.3.3) without requiring separate Read Property, since `Authenticated Users` may already hold Read. By default only `Enterprise Admins`, forest-root `Domain Admins`, and `Local System` hold access on `msKds-ProvRootKey`.
- **Not checked / child-domain caveat:** Individual gMSA `msDS-GroupMSAMembership` permissions are not checked here. When run from a child domain, that child domain's `Domain Admins` remain in the expected privileged set and are not flagged.
- **Skipped / not-pass conditions:** Standard accounts cannot read KDS root key DACLs and will skip—run as **Enterprise Admins** or forest-root **Domain Admins**. Passes if the container is readable and contains no keys; skips if the container is missing (hidden or pre-2012 schema), if List Object mode is enabled or unreadable, or if objects/ACLs are unreadable.
- **Shared mechanics:** Privileged principal resolution, List Object mode, read-only LDAP fallback, and Exchange group notes are documented in [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Dangerous ACLs expose gMSA key objects](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_permissions_gmsa_keys)
- [Microsoft: ms-Kds-Prov-RootKey class, default security descriptor](https://learn.microsoft.com/windows/win32/adschema/c-mskds-provrootkey)
- [Microsoft: MS-ADA2, msKds-RootKeyData](https://learn.microsoft.com/openspecs/windows_protocols/ms-ada2/aa13d9fe-34ec-40db-a6ae-3930f49de815)
- [Microsoft: How to recover from a Golden gMSA attack](https://learn.microsoft.com/troubleshoot/windows-server/windows-security/recover-from-golden-gmsa-attack)
- [Microsoft: Split permissions in Exchange Server](https://learn.microsoft.com/exchange/permissions/split-permissions/split-permissions)

<!--- Results --->

%TestResult%
