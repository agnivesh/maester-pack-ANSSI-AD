This test checks that no enabled user or computer account is allowed to have no password.

This check is not part of the ANSSI checklist. It was added because an account with the `PASSWD_NOTREQD` flag may have an empty password, and a pre-created computer account may still have the password Microsoft documents for a new computer account (its own name in lowercase). An attacker who can sign in as such an account gets a foothold in the domain without having to guess anything. The flag is documented in Microsoft's `userAccountControl` reference.

#### Remediation action

For each account in the result, find out whether it has a password and what it is. Then remove the flag and set a strong password, or disable or delete the account if nobody uses it.

```powershell
Set-ADAccountControl -Identity <account> -PasswordNotRequired $false
Set-ADAccountPassword -Identity <account> -Reset
```

For a computer account that has not joined yet, join the computer or delete the account. For a computer that has joined, reset its secure channel (`Reset-ComputerMachinePassword`) after clearing the flag.

#### How the test works

The test reads the user and computer accounts of the domain, as Maester collects them, and fails when at least one enabled account has `PASSWD_NOTREQD` (0x20) in its `userAccountControl`. The result table shows the type (User, Computer or Domain controller), the account, when its password was last set and its last logon.

The flag permits an empty password. It does not show that the password is empty: a password may have been set after the flag was. The result says so, and the test reports accounts that may be affected, not accounts that are.

Which accounts count:

- Enabled accounts only. A disabled account cannot sign in. The Guest account is disabled and has the flag by default.
- Interdomain trust accounts are exempt (`INTERDOMAIN_TRUST_ACCOUNT`, 0x800): Microsoft documents that they have the flag by default, because trust secrets are kept in other attributes.
- Domain controllers and ordinary computers count. Microsoft's documentation shows no exemption for them, and none for the computer accounts of failover clusters, so the test makes none.
- Pre-created computer accounts count. Microsoft's description of a new computer account gives it the lowercase name as its password until it joins the domain. The result shows the date the password was set, so that an account with a password set long after its creation can be told from one that never joined.

An account whose `userAccountControl` was not returned cannot be assessed, and it is never counted as compliant. A value of 0 counts as not returned. When another account is reported, the test fails and gives the number of accounts it could not assess; otherwise it is skipped. The enabled state is read from the same value.

The test is skipped when the users or the computers were not returned, or when none was: a domain always has some of both, so the account that ran Maester may not be allowed to read them.

List Object mode (third character of `dSHeuristics`) lets whoever controls an object hide it from a search without a trace. When it may be on, a test that finds no account is skipped instead of passing, and a test that finds one fails and gives the doubt.

The test does not look at the password policy, and it does not try any password.

A default Windows Server 2022 or 2025 domain has no enabled account with the flag, so the test passes. This is inferred from the defaults and is not yet confirmed in a lab. Accounts created with some tools can carry the flag until a password is set (Microsoft documents this for accounts created through the ADSI and NetUserAdd interfaces), so a domain with many such accounts may fail.

#### Related links

- [Microsoft Learn: Use the UserAccountControl flags to manipulate user account properties](https://learn.microsoft.com/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)
- [Microsoft Learn: Creating a User (UF_PASSWD_NOTREQD)](https://learn.microsoft.com/windows/win32/ad/creating-a-user)
- [Microsoft Learn: Creating a New Computer Account](https://learn.microsoft.com/windows/win32/netmgmt/creating-a-new-computer-account)
- [Microsoft Learn: Set-ADAccountControl](https://learn.microsoft.com/powershell/module/activedirectory/set-adaccountcontrol)

<!--- Results --->

%TestResult%
