This test checks that no privileged account has the "Password never expires" flag (`DONT_EXPIRE_PASSWORD`) set in `userAccountControl`.

#### Why this matters

Setting `DONT_EXPIRE_PASSWORD` (`0x10000`) exempts a privileged account from domain and fine-grained password expiration policies. If an attacker obtains the account's password or NT hash through credential dumping, phishing, or a past breach, they retain persistent administrative access for as long as the secret remains unchanged.

#### Remediation

ANSSI requires privileged group members to rotate passwords at least every 3 years. For each account in the result, clear **Password never expires** on the **Account** tab in Active Directory Users and Computers or via PowerShell, then rotate its password and enforce expiration through the domain policy or a Fine-Grained Password Policy (PSO):

```powershell
Set-ADAccountControl -Identity <account> -PasswordNeverExpires $false
# Or for user accounts:
Set-ADUser -Identity <account> -PasswordNeverExpires $false
```

If the flag was set for a service account that cannot easily rotate passwords, remove it from all privileged groups, delegate only the minimum required permissions, document its rotation procedure, and disable any unused accounts.

#### Scope and notes

- **Evaluated accounts:** Both enabled and disabled user and computer accounts that are members of ANSSI privileged groups (directly, through nested groups, or via `primaryGroupID`) are checked. Accounts with unreadable `userAccountControl` cannot be assessed.
- **Sibling checks:** `MP.ANSSI.021` checks whether privileged account passwords are older than 3 years; `MP.ANSSI.050` audits the password policies applied to privileged accounts.
- **Privileged group resolution & fail-closed behavior:** Resolves ANSSI privileged groups by SID using read-only LDAP fallback for `member`, `memberOf`, and `primaryGroupID` (subject to the `Connect-Maester` credential caveat). Child-domain runs cannot enumerate members of forest-root `Enterprise Admins` (run the pack against the forest root domain too). Incomplete group resolution or List Object mode prevents a pass; see [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Privileged accounts with never-expiring passwords](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_dont_expire_priv)
- [Microsoft: Use the UserAccountControl flags to manipulate user account properties](https://learn.microsoft.com/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)
- [Microsoft: Appendix B, privileged accounts and groups in Active Directory](https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-b--privileged-accounts-and-groups-in-active-directory)

<!--- Results --->

%TestResult%
