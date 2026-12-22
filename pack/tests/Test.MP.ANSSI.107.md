This test audits the Microsoft Entra seamless single sign-on computer account (`AZUREADSSOACC$`) for password rotation age, Kerberos delegation settings, and AES encryption support.

#### Why this matters

This check is not part of the ANSSI checklist. The Kerberos decryption key of `AZUREADSSOACC$` is shared with Microsoft Entra ID; if compromised, an attacker can forge Kerberos tickets to impersonate any synchronized user into cloud resources. Leaving the key unrotated, enabling delegation on or to the account, or restricting it to RC4/DES weakens that boundary.

#### Remediation

1. Roll over the Kerberos decryption key at least every 30 days from the Microsoft Entra Connect server (once per forest—do not run twice in a row, or Seamless SSO will break until existing tickets expire):

   ```powershell
   $creds = Get-Credential
   Update-AzureADSSOForest -OnPremCredentials $creds
   ```

2. Remove any delegation settings on `AZUREADSSOACC$` (`TRUSTED_FOR_DELEGATION`, `TRUSTED_TO_AUTH_FOR_DELEGATION`, `msDS-AllowedToDelegateTo`, or `msDS-AllowedToActOnBehalfOfOtherIdentity`), as well as any `msDS-AllowedToDelegateTo` entries on other accounts targeting Seamless SSO SPNs.
3. To migrate from RC4 to AES, roll over the decryption key first, then enable AES on `msDS-SupportedEncryptionTypes`.

#### Scope and notes

- **Severity mapping:** Maester reports overall severity **High**. Results are **Medium** when the only finding is a password 31–90 days old, and **High** for a password >90 days old or never set, any delegation on the account or resource-based delegation to the account, or `msDS-SupportedEncryptionTypes` set without AES.
- **Discovery & evaluated conditions:** Searches by `AZUREADSSOACC$` and documented Seamless SSO SPNs (`HTTP/`, `HOST/`, `RestrictedKrbHost/` with `autologon.microsoftazuread-sso.com`, and `HTTP/`, `HOST/` with `aadg.windows.net.nsatc.net`); Microsoft does not publish the full SPN list, so an account registered with other SPNs is found only by its name. Fails when `pwdLastSet` is older than 30 days (measured against the target DC's `currentTime`) or never set (`0`), when delegation is configured on the account or resource-based delegation to it, or when `msDS-SupportedEncryptionTypes` is set without AES. RC4 alongside AES or an unset `msDS-SupportedEncryptionTypes` is noted rather than failed (note that the July 2026 Windows Server update changes the domain default from RC4 to AES-256).
- **Not checked & forest scope:** Does not audit ACLs on `AZUREADSSOACC$` or `msDS-AllowedToDelegateTo` on other accounts. Seamless SSO creates one account per forest in the Entra Connect domain; passes when no account is found.
- **Lab baseline & fail-closed behavior:** A default Windows Server 2022 or 2025 domain without Seamless SSO passes, while one with Seamless SSO and no key rollover fails (inferred from documentation, not yet confirmed in a lab). Skips if DC time or search fails, if required attributes/RBCD descriptors are unreadable, or if List Object mode may hide the account (unless a finding is present). See [Methodology](../METHODOLOGY.md) for LDAP fallback, credential caveat, and List Object mode details.

#### References

- [Microsoft Learn: Microsoft Entra seamless single sign-on, technical deep dive](https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-sso-how-it-works)
- [Microsoft Learn: Seamless SSO frequently asked questions](https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-sso-faq)
- [Microsoft Learn: Quickstart: Microsoft Entra seamless single sign-on](https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-sso-quick-start#roll-over-keys)
- [Microsoft Learn: Defender for Identity, hybrid security posture assessments](https://learn.microsoft.com/defender-for-identity/security-posture-assessments/hybrid-security)

<!--- Results --->

%TestResult%