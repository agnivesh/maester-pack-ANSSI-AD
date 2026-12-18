This test checks that every user and computer account, enabled or disabled, requires Kerberos preauthentication.

Kerberos preauthentication ensures that a user requesting a Ticket Granting Ticket (TGT) knows a given authentication secret. By default, all user accounts require it, because their `DONT_REQ_PREAUTH` property is not set. The property exists for backward compatibility with older Kerberos implementations.

Without preauthentication, anyone can request a ticket encrypted with one of the Kerberos keys of the account, without knowing its password. It is then possible to carry out a brute force or dictionary attack offline to crack the password of the account, if it is not strong enough.

Computer accounts are checked too. A computer account created in advance has a password derived from its name until the computer joins the domain, so with preauthentication disabled its key can be guessed at the first attempt.

#### Remediation action

**General case:** remove the `DONT_REQ_PREAUTH` property from the accounts listed in the results. If an application is not compatible with this change, upgrade it.

```powershell
Set-ADAccountControl -Identity <account> -DoesNotRequirePreAuth $false
```

**Specific cases:** any incompatible software must be upgraded. Until then, the risk can be reduced as follows:

- define a refined password policy through Password Settings Objects (PSO) that enforces a minimum password length of 32 characters;
- define a refined password policy through PSO that enforces a maximum password age of 3 years;
- change the passwords of the affected accounts after modifying the PSO settings;
- enforce AES for the affected accounts.

#### How the test works

The test reads the user and computer accounts of the domain and reports the accounts that have `DONT_REQ_PREAUTH` (`0x400000`) set in `userAccountControl`, enabled or disabled. A disabled account is reported too, because the flag stays on it and applies again as soon as the account is enabled. The result table shows the type (User or Computer) and the enabled state of each account; the enabled cell is empty when the state was not returned.

Each row of the result table starts with the domain that holds the object, read from its distinguished name. A row without one shows the domain that was scanned.

If the read of the users or of the computers fails, the domain controller returns nothing for
them and the test is skipped. It is skipped as well when no user account or no computer account
is in the collected data: a domain always has some of both, so the account that ran Maester may
not be allowed to read them.

An account whose `DONT_REQ_PREAUTH` flag was not returned cannot be assessed, and it is never
counted as compliant. For a computer, a `userAccountControl` of 0 counts as not returned: every
account has an account type flag, so 0 is the value the collector gives when it could not read it. When another account is reported, the test fails and gives the number of
accounts it could not assess; otherwise it is skipped. The verdict does not need the enabled state,
so an account whose enabled state was not returned is still assessed.

In List Object mode (third character of `dSHeuristics` is 1, which is not the default), an account can be hidden from the search without a trace. When the mode is on, or Maester did not return the configuration, so that the mode is unknown, the test does not pass: it is skipped with that reason when it finds nothing wrong. When it finds something, it fails and says so in the result. When `dSHeuristics` returned no value, as by default, the test can still pass, and the result says that the mode could be on.

#### Related links

- [ANSSI Active Directory checkpoints: Kerberos preauthentication disabled](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_kerberos_properties_preauth)
- [Microsoft Learn: Creating a New Computer Account](https://learn.microsoft.com/windows/win32/netmgmt/creating-a-new-computer-account)
- [Microsoft Learn: Use the UserAccountControl flags to manipulate user account properties](https://learn.microsoft.com/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)
- [Microsoft Learn: Set-ADAccountControl](https://learn.microsoft.com/powershell/module/activedirectory/set-adaccountcontrol)

<!--- Results --->

%TestResult%
