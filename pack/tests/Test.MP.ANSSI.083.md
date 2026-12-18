This test checks that no user or computer account stores its password with reversible encryption.

ANSSI lists this as a warning (grade 3), not as a vulnerability. A vulnerability exists only when a privileged account is affected: test MP.ANSSI.063 checks that.

An account with the "Store password using reversible encryption" option (`ENCRYPTED_TEXT_PWD_ALLOWED` in `userAccountControl`) has its password stored in Active Directory in a form that can be turned back into clear text. Anyone with administrator rights on a domain controller can read it. The option exists for applications that need the clear-text password, such as CHAP or digest authentication.

#### Remediation action

For each account in the result, clear the option, then change the password: the stored clear-text form is removed only when the password changes. If an application needs the option, document it, for example in the description of the account.

For a user, clear "Store password using reversible encryption" on the Account tab of its properties, or run this command, then reset the password:

```powershell
Set-ADUser -Identity <account> -AllowReversiblePasswordEncryption $false
```

For a computer that is not a domain controller, run the first command, then the second on the computer itself, as an administrator:

```powershell
Set-ADComputer -Identity <computer> -AllowReversiblePasswordEncryption $false
Reset-ComputerMachinePassword -Credential <account that may reset the password>
```

`Reset-ComputerMachinePassword` exists in Windows PowerShell 5.1, not in PowerShell 7. Do not run it on a domain controller: Microsoft warns that it breaks the replication with the other domain controllers. For a domain controller, follow Microsoft's procedure with `netdom resetpwd`.

#### How the test works

The test reads the user and computer accounts of the domain and fails when at least one has `ENCRYPTED_TEXT_PWD_ALLOWED` (0x80) in its `userAccountControl`, as Maester collects it. The result table shows the type (User or Computer) and the enabled state of each account.

Which accounts count:

- Enabled and disabled accounts. The flag stays on a disabled account, and ANSSI does not exclude it.
- Users and computers. Every account of these two collections is read, whatever its type: this includes trust accounts and group managed service accounts when Maester returns them.
- Privileged accounts too. They are not left out here: MP.ANSSI.063 reports them again as a vulnerability.

The test does not check the password policies that apply the setting to every account of the domain (ANSSI-AD-064 covers that configuration).

An account whose `userAccountControl` was not returned cannot be assessed, and it is never counted as compliant. A value of 0 counts as not returned: every account has an account type flag, so 0 is the value the collector gives when it could not read it. When another account is reported, the test fails and gives the number of accounts it could not assess; otherwise it is skipped. The verdict does not need the enabled state.

The test is skipped when the users or the computers were not returned, or when none was: a domain always has some of both, so the account that ran Maester may not be allowed to read them.

In List Object mode (third character of `dSHeuristics` is 1), an account can be hidden from the search without a trace. When the mode is on, or Maester did not return the configuration, so that the mode is unknown, the test does not pass: it is skipped with that reason when it finds nothing. When it finds an account, it fails and says so in the result.

A default Windows Server 2022 or 2025 domain has no account with this flag, so the test passes. This is inferred from the defaults and is not yet confirmed in a lab.

#### Related links

- [ANSSI Active Directory checklist: Accounts with passwords stored using reversible encryption](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#warning_reversible_password)
- [Microsoft Learn: Use the UserAccountControl flags to manipulate user account properties](https://learn.microsoft.com/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)
- [Microsoft Learn: Store passwords using reversible encryption](https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/store-passwords-using-reversible-encryption)
- [Microsoft Learn: Set-ADUser](https://learn.microsoft.com/powershell/module/activedirectory/set-aduser)
- [Microsoft Learn: Set-ADComputer](https://learn.microsoft.com/powershell/module/activedirectory/set-adcomputer)
- [Microsoft Learn: Reset-ComputerMachinePassword](https://learn.microsoft.com/powershell/module/microsoft.powershell.management/reset-computermachinepassword?view=powershell-5.1)
- [Microsoft Learn: Reset the machine account password of a domain controller with Netdom](https://learn.microsoft.com/troubleshoot/windows-server/windows-security/use-netdom-reset-domain-controller-password)

<!--- Results --->

%TestResult%
