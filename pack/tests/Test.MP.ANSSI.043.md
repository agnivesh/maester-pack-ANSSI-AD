This test checks that no user, computer, or managed service account, enabled or disabled, is restricted to the DES encryption types of Kerberos.

The `USE_DES_KEY_ONLY` flag allows domain controllers to issue Kerberos tickets encrypted with the DES algorithm for an account. The flag exists for backward compatibility with older Kerberos implementations. DES is considered weak and must not be used anymore: a key length of 56 bits means that the encrypted content can be broken with little effort.

An account with this flag significantly weakens the security of the Kerberos tickets that are distributed for it and speeds up brute force cracking attempts of its password.

#### Remediation action

Unset the `USE_DES_KEY_ONLY` flag from the `userAccountControl` attribute of each account listed in the results. This is done by clearing "Use Kerberos DES encryption types for this account" in the account properties, or with:

```powershell
Set-ADAccountControl -Identity <account> -UseDESKeyOnly $false
```

Any software that is incompatible with this change must be upgraded.

#### How the test works

The test reads the user, computer, and managed service accounts of the domain and reports the accounts that have `USE_DES_KEY_ONLY` (`0x200000`) set in `userAccountControl`, enabled or disabled. A disabled account is reported too, because the flag stays on it and applies again as soon as the account is enabled. Managed service accounts that appear in both `ServiceAccounts` and `Computers` are deduplicated by distinguished name or SID and shown with type `MSA`. Maester's `Computers` entries carry no object class and its `ServiceAccounts` category lists only group managed service accounts, so a standalone managed service account — a subclass of `computer` — is told from an ordinary computer by a search of its own, matched by distinguished name; when that search fails, a standalone managed service account may be shown as a computer, and the result says so. The result table shows the type (`User`, `Computer`, or `MSA`) and the enabled state of each account; the cell is empty when it was not returned.

Each row of the result table starts with the domain that holds the object, read from its distinguished name. A row without one shows the domain that was scanned.

If the read of `Users`, `Computers`, or `ServiceAccounts` fails, the domain controller returns nothing for it and the test is skipped. It is skipped as well when no user or computer account is in the collected data: a domain always has some, so the account that ran Maester may not be allowed to read them.

An account whose `USE_DES_KEY_ONLY` flag was not returned cannot be assessed, and it is never counted as compliant. When another account is reported, the test fails and gives the number of accounts it could not assess; otherwise it is skipped. The verdict does not need the enabled state, so an account whose enabled state was not returned is still assessed.

In List Object mode (third character of `dSHeuristics` is 1, which is not the default), an account can be hidden from the search without a trace. When the mode is on, or Maester did not return the configuration, so that the mode is unknown, the test does not pass: it is skipped with that reason when it finds nothing wrong. When it finds something, it fails and says so in the result. When `dSHeuristics` returned no value, as by default, the test can still pass, and the result says that the mode could be on.

#### Related links

- [ANSSI Active Directory checkpoints: Use of Kerberos with weak encryption](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_kerberos_properties_deskey)
- [Microsoft Learn: Remove the highly insecure DES encryption from the user accounts](https://learn.microsoft.com/services-hub/microsoft-engage-center/health/remediation-steps-ad/remove-the-highly-insecure-des-encryption-from-user-accounts)
- [Microsoft Learn: Use the UserAccountControl flags to manipulate user account properties](https://learn.microsoft.com/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)
- [Microsoft Learn: Set-ADAccountControl](https://learn.microsoft.com/powershell/module/activedirectory/set-adaccountcontrol)

<!--- Results --->

%TestResult%
