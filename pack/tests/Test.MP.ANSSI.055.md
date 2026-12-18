This test checks that the password of every trust account has been changed within the last year.

A trust account is the user account, whose name ends with a dollar sign, that holds the secret shared with the other side of a trust relationship. Between Microsoft environments the trust password is changed automatically, so an old password is not expected.

A trust password that has not changed for more than a year points to one of two situations: the trust relationship was deleted while its account remained, or the automatic password change of an active trust does not work. An abandoned account is not monitored by anyone, and an unrenewed trust password stays valid for as long as it is known. A party holding it could keep forging tickets that cross the trust.

#### Remediation action

For each trust account listed in the results, find out which situation applies:

- **Deleted trust relationship:** the account remains while its trust relationship was removed. Delete the account manually.
- **Active trust relationship:** trust passwords should be changed at least once a year, and that change must be automatic between Microsoft environments. Investigate why the automatic renewal does not happen.

#### How the test works

The test reads the user accounts of the domain. A trust account is an account with `INTERDOMAIN_TRUST_ACCOUNT` (`0x800`) set in `userAccountControl`. It is reported when its `pwdLastSet` is more than one year old, or when the password was never set. Disabled trust accounts are reported too.

Each row of the result table starts with the domain that holds the object, read from its distinguished name. A row without one shows the domain that was scanned.

The results list the trust accounts whose password was never set first, then the oldest password
first.

If the read of the users fails, the domain controller returns nothing for them and the test is
skipped. It does not pass on an empty list either: a domain always has user accounts, so the account
that ran Maester may not be allowed to read them.

A user account whose `userAccountControl` was not returned cannot be assessed, and it is never
counted as compliant. When a stale trust account is found, the test fails and gives the number of
accounts it could not assess; otherwise it is skipped.

In List Object mode (third character of `dSHeuristics` is 1, which is not the default), a trust account can be hidden from the search without a trace. When the mode is on, or Maester did not return the configuration, so that the mode is unknown, the test does not pass: it is skipped with that reason when it finds nothing wrong. When it finds something, it fails and says so in the result. When `dSHeuristics` returned no value, as by default, the test can still pass, and the result says that the mode could be on.

#### Related links

- [ANSSI Active Directory checkpoints: Trust account passwords unchanged for more than a year](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_trusts_accounts)

<!--- Results --->

%TestResult%
