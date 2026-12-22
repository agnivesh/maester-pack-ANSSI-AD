This test checks that every privileged account requires Kerberos preauthentication (`DONT_REQ_PREAUTH` not set).

#### Why this matters

When `DONT_REQ_PREAUTH` (`0x400000` in `userAccountControl`) is enabled, the KDC returns an `AS-REP` containing data encrypted with the account's long-term key to anyone who requests it without proving knowledge of the account's password. An attacker can capture this response and perform **AS-REP Roasting** to crack the privileged account's password offline, potentially compromising the entire domain.

#### Remediation

For each account in the result, clear **Do not require Kerberos preauthentication** on the **Account** tab in Active Directory Users and Computers, or run PowerShell:

```powershell
Set-ADAccountControl -Identity <account> -DoesNotRequirePreAuth $false
```

Immediately rotate the account's password afterward, because its encrypted key material may already have been captured, and upgrade any legacy software that required the setting.

#### Scope and notes

- **Evaluated accounts:** Both enabled and disabled user and computer accounts that are members of ANSSI privileged groups (directly, through nested groups, or via `primaryGroupID`) are checked. Accounts with unreadable `userAccountControl` cannot be assessed.
- **Sibling check:** `MP.ANSSI.044` audits `DONT_REQ_PREAUTH` across all user and computer accounts in the domain.
- **Privileged group resolution & fail-closed behavior:** Resolves ANSSI privileged groups by SID using read-only LDAP fallback for `member`, `memberOf`, and `primaryGroupID` (subject to the `Connect-Maester` credential caveat). Child-domain runs cannot enumerate members of forest-root `Enterprise Admins` (run the pack against the forest root domain too). Incomplete group resolution or List Object mode prevents a pass; see [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Kerberos preauthentication disabled for privileged accounts](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_kerberos_properties_preauth_priv)
- [Microsoft: Use the UserAccountControl flags to manipulate user account properties](https://learn.microsoft.com/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)
- [Microsoft: Appendix B, privileged accounts and groups in Active Directory](https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-b--privileged-accounts-and-groups-in-active-directory)

<!--- Results --->

%TestResult%
