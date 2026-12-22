Checks that no enabled user or computer account has the `PASSWD_NOTREQD` (`0x20`) flag set in `userAccountControl`. This check is not part of the ANSSI checklist.

#### Why this matters

An account with `PASSWD_NOTREQD` bypasses domain password length and complexity requirements and may have a blank (empty) password. Accounts can be created with the flag set by legacy ADSI or `NetUserAdd` provisioning until a password is set; if an attacker discovers or authenticates to an enabled account with an empty password, they gain an immediate domain foothold.

#### Remediation

1. For each reported account, verify whether a password is set, clear `PASSWD_NOTREQD`, and set a strong password (or disable/delete the account if unused):
   ```powershell
   Set-ADAccountControl -Identity <account> -PasswordNotRequired $false
   Set-ADAccountPassword -Identity <account> -Reset
   ```
2. For a pre-created computer account that has not joined, join the machine or delete the object; for a joined computer, run `Reset-ComputerMachinePassword` after clearing the flag.

#### Scope and notes

- **Flag vs. actual password:** `PASSWD_NOTREQD` permits an empty password—it does not prove the password is empty, as a password may have been set afterward. The check reports accounts that *may* be affected and includes `pwdLastSet` and `lastLogonTimestamp` to help distinguish joined computers from pre-created accounts. It does not inspect password policies or test passwords.
- **Included and excluded accounts:** Audits **enabled** users, computers, domain controllers, failover cluster computer accounts, and pre-created computer accounts. Disabled accounts (such as `Guest`, which carries `PASSWD_NOTREQD` by default) and interdomain trust accounts (`INTERDOMAIN_TRUST_ACCOUNT`, `0x800`, which carry the flag by default because trust secrets are stored in separate attributes) are excluded.
- **Unreadable `userAccountControl` and visibility:** Accounts with missing or `0` `userAccountControl` cannot be assessed (the check skips if no findings exist, or fails with the unassessed count). Skips if users or computers are missing or empty. In List Object mode (or unknown `dSHeuristics`), the check will not pass (skips if no findings, fails with a caveat if findings exist). See [Methodology](../METHODOLOGY.md).
- **Lab note:** A default Windows Server 2022 or 2025 domain has no enabled `PASSWD_NOTREQD` accounts and passes (inferred from defaults, not yet confirmed in a lab), though domains using ADSI or `NetUserAdd` provisioning may have accounts retaining the flag.

#### References

- [Microsoft Learn: Use the UserAccountControl flags to manipulate user account properties](https://learn.microsoft.com/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)
- [Microsoft Learn: Creating a User (UF_PASSWD_NOTREQD)](https://learn.microsoft.com/windows/win32/ad/creating-a-user)
- [Microsoft Learn: Creating a New Computer Account](https://learn.microsoft.com/windows/win32/netmgmt/creating-a-new-computer-account)
- [Microsoft Learn: Set-ADAccountControl](https://learn.microsoft.com/powershell/module/activedirectory/set-adaccountcontrol)

<!--- Results --->

%TestResult%
