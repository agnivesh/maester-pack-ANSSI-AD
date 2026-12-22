This test checks that every user account with a Service Principal Name (`servicePrincipalName`) explicitly declares Kerberos AES support in `msDS-SupportedEncryptionTypes`.

#### Why this matters

Any authenticated domain user can request a Kerberos service ticket (TGS) for an account with an SPN and crack it offline (**Kerberoasting**). Unlike computer accounts—which update `msDS-SupportedEncryptionTypes` automatically—user service accounts must be configured manually. When `msDS-SupportedEncryptionTypes` is unset or `0`, domain controllers fall back to `DefaultDomainSupportedEncTypes`, which permitted easily cracked RC4 tickets prior to the April 2026 updates (CVE-2026-20833) and still does wherever an administrator overrides the registry default; accounts that explicitly set RC4 without AES (such as `0x4`) also permit RC4 tickets directly.

#### Remediation

For each account in the result, enable AES128 and AES256 on the **Account** tab in Active Directory Users and Computers or via PowerShell (`24` / `0x18` for AES-only, or `28` / `0x1C` if RC4 is temporarily needed):

```powershell
Set-ADUser -Identity <account> -KerberosEncryptionType AES128, AES256
```

Rotate the account's password afterward so Active Directory generates AES keys if the account predates AES support, and upgrade legacy software that cannot use AES. Avoid leaving RC4 enabled (`DefaultDomainSupportedEncTypes` or per-account) once migration is complete, as RC4 remains exposed to CVE-2026-20833.

#### Scope and notes

- **Evaluated accounts:** User accounts (enabled or disabled) matching `(servicePrincipalName=*)` via read-only LDAP fallback. Reported if `msDS-SupportedEncryptionTypes` is unset, `0`, or a valid numeric value lacking both AES128 (`0x8`) and AES256 (`0x10`). Newer MS-KILE 2.2.7 AES types (`0x40`, `0x80`) are not counted as AES.
- **Exclusions:** Computer accounts (including sMSAs and gMSAs), the domain `krbtgt` account (`kadmin/changepw`), and RODC `krbtgt_#####` accounts (identified by a populated `msDS-SecondaryKrbTgtNumber`).
- **What is not checked:** Actual DC `DefaultDomainSupportedEncTypes` registry values or whether AES keys are populated on the account.
- **Fail-closed conditions:** Skips if the domain is missing, the LDAP search fails, or the search returns zero accounts (`krbtgt` always has an SPN). Unreadable `msDS-SupportedEncryptionTypes` looks unset and causes accounts to be reported; unreadable `msDS-SecondaryKrbTgtNumber` causes RODC `krbtgt_#####` accounts to be evaluated as ordinary accounts. Non-numeric `msDS-SupportedEncryptionTypes` values are marked unassessed rather than reported as lacking AES, and prevent a pass (skipping when they are the only issue); hidden-class accounts lacking AES also prevent a pass. Accounts whose `servicePrincipalName` is unreadable cannot be detected.
- **Shared collection & visibility:** Subject to the `Connect-Maester` credential caveat, List Object mode (`dSHeuristics`), and `List Contents` container limits; see [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Service accounts supported encryption algorithms](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_kerberos_properties_encryption)
- [Microsoft: Detect and remediate RC4 usage in Kerberos](https://learn.microsoft.com/windows-server/security/kerberos/detect-remediate-rc4-kerberos)
- [Microsoft: Kerberos protocol registry entries and KDC configuration keys](https://learn.microsoft.com/troubleshoot/windows-server/windows-security/kerberos-protocol-registry-kdc-configuration-keys)
- [Microsoft: KB5021131 (CVE-2022-37966)](https://support.microsoft.com/topic/kb5021131-how-to-manage-the-kerberos-protocol-changes-related-to-cve-2022-37966-fd837ac3-cdec-4e76-a6ec-86e67501407d)
- [Microsoft: CVE-2026-20833 (Kerberos KDC RC4 service ticket issuance)](https://support.microsoft.com/topic/how-to-manage-kerberos-kdc-usage-of-rc4-for-service-account-ticket-issuance-changes-related-to-cve-2026-20833-1ebcda33-720a-4da8-93c1-b0496e1910dc)
- [Microsoft: ms-DS-Secondary-KrbTgt-Number attribute](https://learn.microsoft.com/windows/win32/adschema/a-msds-secondarykrbtgtnumber)
- [Microsoft Defender for Identity: Weak cipher usage](https://learn.microsoft.com/defender-for-identity/security-posture-assessments/accounts)

<!--- Results --->

%TestResult%