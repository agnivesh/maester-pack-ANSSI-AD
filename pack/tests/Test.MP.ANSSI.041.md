This test checks that no more than 10% of the user accounts, enabled or disabled, have a password that never expires.

Active Directory enforces periodic password changes only for accounts whose password is allowed to expire. A password that never expires stays the same until someone changes it by hand, and some of these passwords end up unchanged for more than 10 years, which increases the likelihood of exposure, reuse or weakness. The flag is often set on service accounts and shared accounts, for which no password change procedure is documented.

Should an attacker compromise one of these accounts, they would be able to maintain long-term access to the Active Directory domain.

#### Remediation action

**General case:** accounts must not have the `DONT_EXPIRE_PASSWORD` flag set, so that Active Directory enforces periodic password changes. Unset the flag, usually by clearing "Password never expires" in the Account tab of the user properties, then roll the passwords immediately.

```powershell
Set-ADAccountControl -Identity <account> -PasswordNeverExpires $false
```

Enforcing a short password lifespan may be counterproductive, but never-changing passwords should be avoided. If a long lifespan is accepted for a population of accounts, reflect it explicitly in the password policy through a Password Settings Object (PSO), so that the exception is documented and the organization is never at risk of being unable to change a specific password.

**Service accounts:** user accounts cannot technically be distinguished from non-managed (non-gMSA, non-sMSA) service accounts. Keep an up-to-date list of all service accounts, with for each:

- all information about the account (`sAMAccountName`, description, group membership, specificities);
- the applications or systems using it;
- the last time its password was changed;
- a procedure to change its password;
- a person or a team responsible for its lifecycle.

#### How the test works

The test reads the user accounts of the domain, enabled or disabled. It fails when more than 10% of them have `DONT_EXPIRE_PASSWORD` (`0x10000`) set in `userAccountControl`. Disabled accounts are counted, in the count and in the total, because the flag stays on them and applies again as soon as they are enabled. The result table shows the enabled state of each account; the cell is empty when it was not returned. Computer accounts are not counted: a member computer changes its own password, every 30 days by default under its "Domain member: Maximum machine account password age" setting, and the expiration of the domain password policy does not govern it.

The results list the accounts with the oldest password first, up to 100 accounts.

Each row of the result table starts with the domain that holds the object, read from its distinguished name. A row without one shows the domain that was scanned.

If the read of the users fails, the domain controller returns nothing for them and the test is
skipped. It is skipped as well when no user account is in the collected data: a domain always
has some, so the account that ran Maester may not be allowed to read them.

A user account whose `DONT_EXPIRE_PASSWORD` flag was not returned cannot be assessed, and it is
never counted as compliant. When the limit is exceeded even if all these accounts were compliant,
the test fails and gives their number; otherwise it is skipped. The verdict does not need the
enabled state, so an account whose enabled state was not returned is still counted.

In List Object mode (third character of `dSHeuristics` is 1, which is not the default), an account can be hidden from the search without a trace. When the mode is on, or Maester did not return the configuration, so that the mode is unknown, the test does not pass: it is skipped with that reason when it finds nothing wrong. When the limit is exceeded among the accounts it was given, it fails and says so in the result. When `dSHeuristics` returned no value, as by default, the test can still pass, and the result says that the mode could be on.

#### Related links

- [ANSSI Active Directory checkpoints: Accounts with never-expiring passwords](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_dont_expire)
- [Microsoft Learn: Use the UserAccountControl flags to manipulate user account properties](https://learn.microsoft.com/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)
- [Microsoft Learn: Set-ADAccountControl](https://learn.microsoft.com/powershell/module/activedirectory/set-adaccountcontrol)

<!--- Results --->

%TestResult%
