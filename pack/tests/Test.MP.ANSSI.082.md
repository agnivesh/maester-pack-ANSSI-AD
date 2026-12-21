Checks that no user or computer account has a password older than 3 years (`pwdLastSet` more than 3 years before the run time in UTC). ANSSI lists this checkpoint as a warning (grade 1); privileged accounts exceeding 3 years are reported as a vulnerability by `MP.ANSSI.021`.

#### Why this matters

A password that has not changed in years gives an attacker who previously compromised a hash or credential—via kerberoasting, LSASS dumping, or NTDS extraction—persistent access to the account. Stale computer passwords also indicate abandoned machines, broken secure channels, or accounts configured to skip automatic 30-day machine password rotation.

#### Remediation

- **Active accounts:** Rotate the password and enforce a password policy shorter than 3 years (for example, via a Fine-Grained Password Policy).
- **Unused accounts:** Neutralize the account by disabling it, removing it from all groups, and assigning a random password (enabling **Smart card is required for interactive logon** / `SMARTCARD_REQUIRED` forces the DC to set a random password). Optionally move it to a dedicated OU and document the reason and date in `description`.

#### Scope and notes

- **Account scope:** Audits enabled and disabled user accounts, computer accounts (including domain controllers), trust accounts (`DOMAIN$`), managed service accounts (when returned by Maester), and built-in accounts (`Administrator`, `krbtgt`—note `MP.ANSSI.045` enforces a 1-year limit on `krbtgt`). Results are sorted oldest first, include the domain parsed from each DN, and note how many are disabled.
- **Disambiguating `pwdLastSet = 0` vs. unreadable:** Because Maester omits `pwdLastSet` both when it is `0` (never set or must change at next logon) and when unreadable, the pack runs a read-only LDAP query `(&(objectClass=user)(pwdLastSet=0))` per [Methodology](../METHODOLOGY.md):
  - Accounts with `pwdLastSet = 0` (such as the disabled `Guest` account by default) are excluded from failure and counted in the output.
  - Accounts missing `pwdLastSet` that are not in the `pwdLastSet=0` result—or any missing date if that LDAP query fails—cannot be assessed (skips if no findings exist, fails with the unassessed count otherwise).
- **Skip and visibility rules:** Skips if users or computers are missing or empty. In List Object mode (or unknown `dSHeuristics`), the check will not pass (skips if no findings, fails with a caveat if findings exist). See [Methodology](../METHODOLOGY.md).
- **Lab note:** A newly installed Windows Server 2022 or 2025 domain passes (inferred from defaults, not yet confirmed in a lab).

#### References

- [ANSSI Active Directory checklist: Password age too old](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#warning_password_change)
- [Microsoft Learn: Review the accounts whose attribute pwdlastset has a zero value](https://learn.microsoft.com/services-hub/health/remediation-steps-ad/review-accounts-whose-attribute-pwdlastset-has-a-zero-value)
- [Microsoft Learn: Active Directory accounts, the Guest account](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-default-user-accounts#guest-account)
- [Microsoft Learn: Maximum password age](https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/maximum-password-age)
- [Microsoft Learn: Use the UserAccountControl flags to manipulate user account properties](https://learn.microsoft.com/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)

<!--- Results --->

%TestResult%
