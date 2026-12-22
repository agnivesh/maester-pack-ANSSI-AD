This test checks that no privileged account has the "Store password using reversible encryption" flag (`ENCRYPTED_TEXT_PWD_ALLOWED`) set in `userAccountControl`.

#### Why this matters

When `ENCRYPTED_TEXT_PWD_ALLOWED` (`0x80`) is enabled, Active Directory stores the account's password in a reversible format rather than a one-way hash. Anyone with administrative access to a domain controller—or who performs **DCSync** or extracts `NTDS.dit`—can recover the plaintext password of the privileged account directly.

#### Remediation

For each account in the result, clear **Store password using reversible encryption** on the **Account** tab in Active Directory Users and Computers (or run `Set-ADAccountControl -AllowReversiblePasswordEncryption $false`), then immediately change the account's password:

```powershell
Set-ADAccountControl -Identity <account> -AllowReversiblePasswordEncryption $false
```

Rotating the password is required because the stored reversible secret is only purged when the password is changed. If a legitimate business need exists, document it (for example, in the account description) and plan to remove the dependency.

#### Scope and notes

- **Evaluated accounts:** Enabled and disabled privileged user and computer accounts. Accounts with unreadable `userAccountControl` cannot be assessed.
- **Sibling check:** `MP.ANSSI.064` checks the domain-root `pwdProperties` flag (`DOMAIN_PASSWORD_STORE_CLEARTEXT`); it does not evaluate fine-grained password policies (PSOs).
- **Privileged group resolution & fail-closed behavior:** Resolves ANSSI privileged groups by SID using read-only LDAP fallback for `member`, `memberOf`, and `primaryGroupID` (subject to the `Connect-Maester` credential caveat). Child-domain runs cannot enumerate members of forest-root `Enterprise Admins` (run the pack against the forest root domain too), and a child-domain account privileged only through forest-root `Enterprise Admins` is not assessed by either the child-domain run or the forest-root run. Incomplete group resolution or List Object mode prevents a pass; see [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Privileged accounts with passwords stored using reversible encryption](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_reversible_password_priv_uac)
- [Microsoft: Use the UserAccountControl flags to manipulate user account properties](https://learn.microsoft.com/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)
- [Microsoft: Store passwords using reversible encryption](https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/store-passwords-using-reversible-encryption)

<!--- Results --->

%TestResult%
