This test checks that Active Directory LAPS password attributes in the schema have the confidential bit (`0x80`) set in `searchFlags`.

#### Why this matters

This check is not part of the ANSSI checklist. Without the `fCONFIDENTIAL` (`0x80`) bit in `searchFlags`, any principal with standard read access to computer objects can read LAPS attributes without needing the `Control access` extended right. On clear-text LAPS attributes (`msLAPS-Password`, `ms-Mcs-AdmPwd`), this exposes the plaintext local administrator password; on encrypted LAPS attributes, it exposes the encrypted ciphertext rather than the plaintext password, but still violates Microsoft's documented schema defaults.

#### Remediation

1. As a member of **Schema Admins** connected to the Schema Master, restore `0x80` (`fCONFIDENTIAL`) in `searchFlags` on each listed attribute while preserving existing bits (Microsoft's documented default for Windows LAPS password attributes is `904`: `fRODCFilteredAttribute` + `fNEVERVALUEAUDIT` + `fCONFIDENTIAL` + `fPRESERVEONDELETE`). Base schema attributes (`systemFlags` `0x10`) cannot be marked confidential (the `0x80` bit is ignored), and the result flags them for that reason. Schema changes replicate forest-wide and cannot be undone easily, so test them in a lab first.
2. Investigate why the bit was cleared and audit who has read computer objects in the interim.

#### Scope and notes

- **Severity mapping:** Maester reports overall severity **High**; per-finding severity is **High** when a clear-text attribute (`msLAPS-Password`, `ms-Mcs-AdmPwd`) lacks `0x80`, and **Medium** when only encrypted attributes (`msLAPS-EncryptedPassword`, `msLAPS-EncryptedPasswordHistory`, `msLAPS-EncryptedDSRMPassword`, `msLAPS-EncryptedDSRMPasswordHistory`) lack it. `msLAPS-CurrentPasswordVersion` and expiration attributes hold no passwords and are not checked.
- **Base schema attributes (`systemFlags` `0x10`):** Microsoft's `Search-Flags` reference notes that `0x80` is ignored for base schema attributes (documented up to Windows Server 2012; Windows Server 2025 behavior is unconfirmed, though Windows LAPS password attributes are normally schema extensions added by `Update-LapsADSchema`). Without `0x80`, base attributes fail; with `0x80`, they are treated as not assessed (skipped unless another attribute is exposed).
- **Not checked & lab baseline:** Does not check OU extended rights (use `Find-LapsADExtendedRights`). Passes when none of the LAPS password attributes exist in the schema. Default Windows Server 2022/2025 forests pass (inferred from documentation, not yet confirmed in a lab).
- **Fail-closed behavior:** Uses the pack's read-only LDAP fallback; skips if the schema cannot be read, or (when no exposed attribute is found) if `searchFlags` cannot be read or List Object mode may hide schema attributes—a confirmed exposed attribute still fails and reports any unassessed attributes. See [Methodology](../METHODOLOGY.md) for LDAP fallback, credential caveat, and List Object mode details.

#### References

- [Microsoft Learn: Windows LAPS schema extensions reference](https://learn.microsoft.com/windows-server/identity/laps/laps-technical-reference)
- [Microsoft Learn: Mark an attribute as confidential](https://learn.microsoft.com/troubleshoot/windows-server/windows-security/mark-attribute-as-confidential)
- [Microsoft Learn: MS-ADTS 3.1.1.4.4 Extended Access Checks](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/e6685d31-5d87-42d0-8a5f-e55d337f47cd)
- [Microsoft Learn: Search-Flags attribute](https://learn.microsoft.com/windows/win32/adschema/a-searchflags)

<!--- Results --->

%TestResult%