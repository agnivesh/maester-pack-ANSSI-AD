Checks that the domain root's `pwdProperties` attribute does not have the `DOMAIN_PASSWORD_STORE_CLEARTEXT` flag (`16`) enabled.

#### Why this matters

When `DOMAIN_PASSWORD_STORE_CLEARTEXT` is set on the domain root, every password subsequently changed in the domain is stored using reversible encryption. Anyone who obtains a copy of `NTDS.dit` or compromises a domain controller can recover those passwords in clear text rather than only their hashes.

#### Remediation

1. Disable **Store passwords using reversible encryption** in the Default Domain Policy GPO or via PowerShell:
   ```powershell
   Set-ADDefaultDomainPasswordPolicy -Identity <domain> -ReversibleEncryptionEnabled $false
   ```
2. Rotate passwords for all accounts whose passwords were changed while the setting was enabled—clearing the flag prevents future reversible storage but does not remove existing reversible ciphertexts. Enable this setting only if a legacy protocol (such as CHAP or IIS Digest Authentication) strictly requires it.

#### Scope and notes

- **Domain-root scope only:** Evaluates only bit `16` (`DOMAIN_PASSWORD_STORE_CLEARTEXT`) of `pwdProperties` on the domain naming context root. Other `pwdProperties` flags (`1` `DOMAIN_PASSWORD_COMPLEX`, `2` `DOMAIN_PASSWORD_NO_ANON_CHANGE`, `4` `DOMAIN_PASSWORD_NO_CLEAR_CHANGE`, `8` `DOMAIN_LOCKOUT_ADMINS`, `32` `DOMAIN_REFUSE_PASSWORD_CHANGE`), Fine-Grained Password Policies, and per-account `ENCRYPTED_TEXT_PWD_ALLOWED` flags (`MP.ANSSI.063` and `MP.ANSSI.082`) are not evaluated here.
- **Skip conditions:** Skips if the domain object is missing from Maester's snapshot or if `pwdProperties` does not have an integer value.

#### References

- [ANSSI Active Directory checkpoints: Passwords stored in cleartext because of a configuration at the naming context root](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_reversible_password_priv_namingcontext)
- [Microsoft Learn: Store passwords using reversible encryption](https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/store-passwords-using-reversible-encryption)
- [Microsoft Learn: Pwd-Properties attribute](https://learn.microsoft.com/windows/win32/adschema/a-pwdproperties)
- [Microsoft Learn: Set-ADDefaultDomainPasswordPolicy](https://learn.microsoft.com/powershell/module/activedirectory/set-addefaultdomainpasswordpolicy)

<!--- Results --->

%TestResult%
