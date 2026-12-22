Checks that no user or computer account has the `ENCRYPTED_TEXT_PWD_ALLOWED` (`0x80`) flag set in `userAccountControl`, which allows storing its password using reversible encryption. ANSSI lists this checkpoint as a warning (grade 3); privileged accounts with this flag are reported as a vulnerability by `MP.ANSSI.063`.

#### Why this matters

Passwords stored with reversible encryption can be decrypted back to clear text by anyone who compromises a domain controller or extracts `NTDS.dit`. Even if an application originally required it for legacy protocols such as CHAP or Digest authentication, any account with this flag exposes its plaintext password to domain-level attackers.

#### Remediation

1. Clear **Store password using reversible encryption** on the account's **Account** tab (or via PowerShell), then **reset the password**—clearing the flag alone does not remove the already-stored reversible ciphertext:
   ```powershell
   Set-ADUser -Identity <account> -AllowReversiblePasswordEncryption $false
   ```
2. For non-DC computer accounts, clear the flag and reset the machine password locally on the computer (using Windows PowerShell 5.1, as `Reset-ComputerMachinePassword` is not in PowerShell 7):
   ```powershell
   Set-ADComputer -Identity <computer> -AllowReversiblePasswordEncryption $false
   Reset-ComputerMachinePassword -Credential <account>
   ```
   **Never** run `Reset-ComputerMachinePassword` on a domain controller; use `netdom resetpwd` per Microsoft guidance if a DC is affected.

#### Scope and notes

- **Account scope and sibling checks:** Audits enabled and disabled users, computers, trust accounts, and gMSAs (when returned by Maester), including privileged accounts (`MP.ANSSI.063` also flags privileged accounts as a vulnerability). Domain-root password policy settings are audited separately by `MP.ANSSI.064`.
- **Unreadable `userAccountControl` and visibility:** An account with missing or `0` `userAccountControl` cannot be assessed (the check skips if no findings exist, or fails with the unassessed count). Skips if users or computers are missing or empty. In List Object mode (or unknown `dSHeuristics`), the check will not pass (skips if no findings, fails with a caveat if findings exist). See [Methodology](../METHODOLOGY.md).
- **Lab note:** A default Windows Server 2022 or 2025 domain passes (inferred from defaults, not yet confirmed in a lab).

#### References

- [ANSSI Active Directory checkpoints: Accounts with passwords stored using reversible encryption](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#warning_reversible_password)
- [Microsoft Learn: Use the UserAccountControl flags to manipulate user account properties](https://learn.microsoft.com/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)
- [Microsoft Learn: Store passwords using reversible encryption](https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/store-passwords-using-reversible-encryption)
- [Microsoft Learn: Set-ADUser](https://learn.microsoft.com/powershell/module/activedirectory/set-aduser)
- [Microsoft Learn: Set-ADComputer](https://learn.microsoft.com/powershell/module/activedirectory/set-adcomputer)
- [Microsoft Learn: Reset-ComputerMachinePassword](https://learn.microsoft.com/powershell/module/microsoft.powershell.management/reset-computermachinepassword?view=powershell-5.1)
- [Microsoft Learn: Reset the machine account password of a domain controller with Netdom](https://learn.microsoft.com/troubleshoot/windows-server/windows-security/use-netdom-reset-domain-controller-password)

<!--- Results --->

%TestResult%
