This test checks that writable and read-only domain controllers support AES and do not enable obsolete (DES) or weak (RC4) Kerberos encryption types.

#### Why this matters

Supporting DES (`DES-CBC-CRC` / `DES-CBC-MD5`) or RC4 (`RC4-HMAC`) in Kerberos weakens ticket encryption and allows attackers to crack service tickets or TGTs faster (for example via Kerberoasting or AS-REP Roasting) or downgrade session security. AES (`AES128-CTS-HMAC-SHA1-96` and `AES256-CTS-HMAC-SHA1-96`) has been supported since Windows Server 2008 and should be enforced once legacy clients are retired.

#### Remediation

1. Configure `Computer Configuration\Windows Settings\Security Settings\Local Policies\Security Options\Network security: Configure encryption types allowed for Kerberos` in a GPO applied to all DCs/RODCs (such as Default Domain Controllers Policy) rather than editing `msDS-SupportedEncryptionTypes` directly:
   - **ANSSI level 3:** Enable RC4-HMAC, AES128-CTS-HMAC-SHA1-96, AES256-CTS-HMAC-SHA1-96, and Future encryption types.
   - **ANSSI level 4:** Enable only AES128-CTS-HMAC-SHA1-96, AES256-CTS-HMAC-SHA1-96, and Future encryption types.
2. Before removing RC4, verify in DC Security logs (Events `4768` and `4769`) that tickets use `0x11` (AES128) or `0x12` (AES256). Restart DCs after the GPO applies so they update `msDS-SupportedEncryptionTypes`.

#### Scope and notes

- **Severity:** High (ANSSI level 2) if DES (`0x1`, `0x2` in `msDS-SupportedEncryptionTypes`, or `USE_DES_KEY_ONLY` `0x200000` in `userAccountControl`) is enabled; Medium (ANSSI level 3) if neither AES128 (`0x8`) nor AES256 (`0x10`) is enabled (missing values fail here; MS-KILE SHA-2 AES bits `0x40`/`0x80` are not counted as AES); Low (ANSSI level 4) if RC4 (`0x4`) is enabled. Maester reports the highest severity found (High overall).
- **Evaluated scope:** Identifies DCs by `userAccountControl` (`SERVER_TRUST_ACCOUNT` `0x2000` or `PARTIAL_SECRETS_ACCOUNT` `0x04000000`), Configuration partition DC entries, or primary group ID (`516` or `521`), matching ANSSI-AD-006. Reads `msDS-SupportedEncryptionTypes` and `userAccountControl` on DCs of the collected domain via LDAP fallback (ignores `Connect-Maester` credentials; see [Methodology](../METHODOLOGY.md)). Does not read GPO settings, `DefaultDomainSupportedEncTypes`, or live ticket encryption types.
- **Entra Kerberos exclusion:** Excludes Microsoft Entra Kerberos (`AzureADKerberos`) candidates when their SID matches the documented SCP (`CN=900274c4-b7d2-43c8-90ee-00a9f650e335,CN=AzureAD,CN=System`), as in ANSSI-AD-006 (only when at least one detected controller is not a candidate; if all detected controllers are candidates, none are excluded).
- **Skip / not-pass conditions:** Skips if computers/DC entries are missing, no DC is found, or the LDAP search fails. If any DC account is missing, has a non-numeric value, or lacks `userAccountControl`, skips when no weak algorithm is found and fails with the unassessed count when one is found. Does not pass when List Object mode is enabled (`dSHeuristics` 3rd char = `1`) or the Configuration partition is not returned; an absent `dSHeuristics` value (the default) can still pass with a note (see [Methodology](../METHODOLOGY.md)).

#### References

- [ANSSI Active Directory checkpoints: DC/RODC supported encryption algorithms](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_dc_crypto)
- [Microsoft Learn: Network security: Configure encryption types allowed for Kerberos](https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-configure-encryption-types-allowed-for-kerberos)
- [Microsoft Learn: Detect and remediate RC4 usage in Kerberos](https://learn.microsoft.com/windows-server/security/kerberos/detect-remediate-rc4-kerberos)

<!--- Results --->

%TestResult%
