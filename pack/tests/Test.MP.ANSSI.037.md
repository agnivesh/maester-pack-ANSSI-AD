Audits enabled user and computer accounts to ensure no more than `25%` are dormant (password older than 3 years or never set, and no authentication for more than 1 year or created more than 1 year ago without authenticating).

#### Why this matters

Dormant accounts typically represent departed users, retired servers, or decommissioned applications that still retain active credentials and permissions. Attackers can compromise or reactivate stale accounts stealthily—especially if they hold privileges—and a high dormant ratio undermines access-rights accountability.

#### Remediation

Separate truly obsolete accounts (users, computers, administrators, and service accounts) from legitimate rarely used accounts (such as emergency break-glass accounts or functional Exchange accounts), and disable or delete obsolete accounts. When disabling an account while preserving audit history:

1. Disable the account and remove all of its group memberships.
2. Randomize its password (or enable **Smart card is required for interactive logon** to force a random password).
3. Optionally move it to a dedicated OU and record the context (date and reason) in `description`.

#### Scope and notes

- **Severity and reporting:** Rated **Critical** (ANSSI level 1). Reports up to `100` dormant accounts, ordered by oldest `pwdLastSet` first. Note that `lastLogonTimestamp` is only updated at recent domain functional levels, so accounts in very old domains may appear dormant.
- **Fail-closed behavior:** Skips if users or computers fail to load, or if zero enabled users or zero enabled computers are returned. Accounts missing `userAccountControl` (cannot be assessed as disabled) and enabled accounts missing both `lastLogonTimestamp` and creation date (`whenCreated`) are counted as unassessed; if the `25%` limit is exceeded even assuming all unassessed accounts are active, the check fails and reports their count, otherwise it skips.
- **Shared collection mechanics:** Uses List Object mode checks as described in [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Dormant accounts](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_user_accounts_dormant)

<!--- Results --->

%TestResult%
