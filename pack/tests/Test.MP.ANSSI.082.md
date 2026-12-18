This test checks that no user or computer account has kept the same password for more than 3 years.

ANSSI lists this as a warning (grade 1), not as a vulnerability. Privileged accounts that exceed the limit are a vulnerability: test MP.ANSSI.021 checks them.

A password that never changes gives an attacker who obtained it, once, a lasting access. A password renewal policy and the disabling of unused accounts remove most of these cases.

#### Remediation action

For each account in the result, decide:

- **The account is used:** change its password, and set up a renewal policy with a period shorter than 3 years (for example with a fine-grained password policy).
- **The account is no longer used:** neutralize it. Disable it, remove it from all its groups, and give it a random password. Selecting "Smart card is required for interactive logon" in the properties of the account (the `SMARTCARD_REQUIRED` flag of `userAccountControl`) makes the domain controller set a random password. Optionally move it to a dedicated organizational unit and note the reason and date in its description.

#### How the test works

The test reads the user and computer accounts of the domain and fails when the `pwdLastSet` of at least one is more than 3 years ago, counted from the time of the run in UTC. The result table lists these accounts, the oldest first, with their type, enabled state, password date and last logon.

Which accounts count:

- Enabled and disabled accounts. ANSSI does not exclude disabled accounts. An account neutralized as ANSSI advises, with a random password, is reported again 3 years after that change. The result says how many of the accounts are disabled.
- Users and computers. A computer changes its password every 30 days by default, so a computer in the result is switched off, no longer in use, or set not to change its password. Domain controllers are included.
- Trust accounts (the `DOMAIN$` accounts of trusts) and managed service accounts, when Maester returns them. Their password is changed automatically, so a date older than 3 years means that this automatic change does not work.
- The built-in accounts, such as Administrator and krbtgt. ANSSI-AD-045 applies a limit of one year to krbtgt.

Maester gives no password date for an account in two cases: `pwdLastSet` is 0, or the domain controller did not return it. The pack tells them apart by reading, itself and as the identity that runs Maester, the accounts that have `pwdLastSet` 0 (a search that the domain controller evaluates, `(&(objectClass=user)(pwdLastSet=0))`):

- `pwdLastSet` 0 means that no password was ever set, or that it must be changed at next logon. Its age is not 3 years, so such an account is not judged and does not block a pass. The result gives their number. In a default domain, the disabled Guest account is one: Microsoft documents that it has a blank password, and its own pwdLastSet query for "never set" accounts leaves out the Guest account by its SID (-501). Whether the default value is 0 is not yet confirmed in a lab.
- An account with no date that is not in that list cannot be assessed, and it is never counted as compliant. The same holds when the search for `pwdLastSet` 0 fails: the result gives the error. When another account is reported, the test fails and gives the number of accounts it could not assess; otherwise it is skipped. The verdict does not need the enabled state.

The test is skipped when the users or the computers were not returned, or when none was: a domain always has some of both, so the account that ran Maester may not be allowed to read them.

In List Object mode (third character of `dSHeuristics` is 1), an account can be hidden from the search without a trace. When the mode is on, or Maester did not return the configuration, so that the mode is unknown, the test does not pass: it is skipped with that reason when it finds nothing. When it finds an account, it fails and says so in the result.

Each row of the result table starts with the domain that holds the object, read from its distinguished name. A table is capped, and says how many rows it shows when there are more.

A newly installed Windows Server 2022 or 2025 domain has no password older than 3 years, and the accounts with `pwdLastSet` 0 (such as Guest) do not block the pass, so the test passes and says how many accounts it did not judge. This is inferred from the defaults and is not yet confirmed in a lab.

#### Related links

- [ANSSI Active Directory checklist: Password age too old](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#warning_password_change)
- [Microsoft Learn: Review the accounts whose attribute pwdlastset has a zero value](https://learn.microsoft.com/services-hub/health/remediation-steps-ad/review-accounts-whose-attribute-pwdlastset-has-a-zero-value)
- [Microsoft Learn: Active Directory accounts, the Guest account](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-default-user-accounts#guest-account)
- [Microsoft Learn: Maximum password age](https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/maximum-password-age)
- [Microsoft Learn: Use the UserAccountControl flags to manipulate user account properties](https://learn.microsoft.com/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)

<!--- Results --->

%TestResult%
