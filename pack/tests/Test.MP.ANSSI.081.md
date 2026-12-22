Checks that no account has `adminCount` set to `0` and no enabled account has `adminCount` set to `1` without currently belonging to a protected group. ANSSI lists this checkpoint as a warning (grade 1 for orphaned `adminCount=1`, grade 3 for `adminCount=0`).

#### Why this matters

When an account joins an `AdminSDHolder`-protected group, Active Directory sets `adminCount=1`, disables permission inheritance, and overwrites its ACL with `AdminSDHolder`'s permissions. Removing the account from the group leaves `adminCount=1` and inheritance disabled. An orphaned `adminCount=1` account may retain residual object ownership or delegated privileges from its former role, while `adminCount=0` often indicates someone manually reset the attribute without restoring inheritance or reviewing those residual rights.

#### Remediation

For each account reported:

1. Investigate and document why `adminCount` was set, what the account did (and what residual rights or object ownership it may retain), and stop temporarily adding accounts to privileged groups.
2. If the account is no longer needed or the risk is unacceptable, neutralize it: disable it, remove it from all groups, set a random password (setting `SMARTCARD_REQUIRED` forces a random password), and optionally move it to a quarantine OU.
3. If the risk is accepted, set `adminCount` to `0` and document the account (it will continue to appear at grade 3 for visibility, as ANSSI intends), and re-enable ACL inheritance or reset permissions on the object's **Security > Advanced** tab if appropriate.

#### Scope and notes

- **Severity grades:**
  - **Grade 1:** Enabled accounts with `adminCount=1` that are not currently protected (excludes ANSSI privileged groups, `Replicator` via direct/nested membership, `Read-only Domain Controllers` via direct/nested/`primaryGroupID` `521` membership, the `krbtgt` account by RID `502`, and disabled accounts). Note: `Replicator` is a built-in group and cannot be a primary group; `LDAP_MATCHING_RULE_IN_CHAIN` does not follow `primaryGroupID`, so a group reached only through a read-only DC's primary group is not followed. RODC `krbtgt_*` accounts are disabled and excluded; an enabled account merely named like one is reported.
  - **Grade 3:** Any account (enabled or disabled, privileged or not) with `adminCount=0`. Missing `adminCount` is normal and not reported.
- **Read-only LDAP and fail-closed checks:** Queries `(&(objectClass=user)(adminCount=*))` directly on the DC as described in [Methodology](../METHODOLOGY.md).
  - Unassessed if privileged-account data is incomplete, `Replicator`/`Read-only Domain Controllers` cannot be read, `userAccountControl` is missing, or `adminCount` is neither `0` nor `1`.
  - Skips if no findings exist and the query returns zero `adminCount=1` accounts (since `Administrator` and `krbtgt` always have `adminCount=1`, this indicates missing read access); `adminCount=0` findings are still reported if present.
  - **Per-account visibility caveat:** If the scanning identity cannot read `adminCount` on an individual account, the `(adminCount=*)` search omits that account without error. A readable `adminCount=1` on another account (such as `Administrator` or `krbtgt`) still satisfies the zero-results safeguard, so this per-account restriction can go unnoticed and the check can pass.
  - In List Object mode (or unknown `dSHeuristics`), the check will not pass (skips if no findings, fails with a caveat if findings exist). In a child domain, forest-root `Enterprise Admins` are not checked; run the pack against the root domain too.
- **Lab note:** A freshly installed domain passes (inferred from Microsoft documentation, not yet confirmed in a lab).

#### References

- [ANSSI Active Directory checklist: Accounts with the adminCount attribute](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#warning_admincount)
- [Microsoft Learn: Appendix C, Protected Accounts and Groups in Active Directory](https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)
- [Microsoft Learn: Use the UserAccountControl flags to manipulate user account properties](https://learn.microsoft.com/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)

<!--- Results --->

%TestResult%
