Audits all user, computer, and managed service accounts (enabled or disabled) to ensure none have the `USE_DES_KEY_ONLY` (`0x200000`) flag set in `userAccountControl`.

#### Why this matters

`USE_DES_KEY_ONLY` restricts Kerberos tickets issued for an account to 56-bit DES encryption. DES is cryptographically broken and can be cracked offline with minimal effort, exposing the account's password and weakening Kerberos ticket security.

#### Remediation

Clear **Use Kerberos DES encryption types for this account** (`USE_DES_KEY_ONLY`) on each affected account and upgrade any legacy software that still requires DES:

```powershell
Set-ADAccountControl -Identity <account> -UseDESKeyOnly $false
```

#### Scope and notes

- **Included accounts:** Evaluates `Users`, `Computers`, and `ServiceAccounts` (enabled or disabled, since the flag persists if re-enabled), deduplicating MSAs across `ServiceAccounts` and `Computers` by DN or SID. Runs an LDAP query to distinguish standalone and delegated MSAs (a `computer` subclass) from ordinary computers; this discovery can miss hidden or never-installed standalone MSAs and dMSAs (see `MP.ANSSI.048`), so a pass does not guarantee full coverage of all managed service accounts. If that LDAP query fails, standalone MSAs may be labeled `Computer` and the search failure is noted in failure results (passing results omit the search-failure note).
- **Fail-closed behavior:** Skips if `Users`, `Computers`, or `ServiceAccounts` fail to load, or if no user or computer is returned. Accounts missing `USE_DES_KEY_ONLY` cannot be assessed; if another account fails, the check fails and reports the unassessed count, otherwise it skips. A missing enabled state does not block assessment.
- **Shared collection mechanics:** Uses read-only LDAP fallback (without `Connect-Maester` credentials) and List Object mode checks as described in [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Use of Kerberos with weak encryption](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_kerberos_properties_deskey)
- [Microsoft Learn: Remove the highly insecure DES encryption from the user accounts](https://learn.microsoft.com/services-hub/microsoft-engage-center/health/remediation-steps-ad/remove-the-highly-insecure-des-encryption-from-user-accounts)
- [Microsoft Learn: Use the UserAccountControl flags to manipulate user account properties](https://learn.microsoft.com/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)
- [Microsoft Learn: Set-ADAccountControl](https://learn.microsoft.com/powershell/module/activedirectory/set-adaccountcontrol)

<!--- Results --->

%TestResult%
