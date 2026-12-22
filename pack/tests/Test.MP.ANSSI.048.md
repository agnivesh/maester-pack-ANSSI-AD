This test checks for enabled managed service accounts (gMSA, sMSA, and dMSA) whose password has not been rotated for more than 90 days or has no password date (`pwdLastSet = 0`).

#### Why this matters

Managed service accounts automatically generate and rotate long, random passwords—every 30 days by default—to eliminate manual secret management. If an enabled account's password has not changed in over 90 days, automatic rotation is broken, unused accounts are lingering, or an attacker may have tampered with the account or host policy to keep a stolen secret valid indefinitely.

#### Remediation

Investigate why password rotation stopped for each listed account:

- **Standalone MSA (`sMSA`):** On the host where the account is installed, verify that **Domain member: Disable machine account password changes** (`DisablePasswordChange` absent or `0`) is disabled and **Domain member: Maximum machine account password age** (`MaximumPasswordAge`) is set to `30` days, with no GPO overriding them.
- **Group MSA (`gMSA`):** Check `msDS-ManagedPasswordInterval`. This interval can only be set at creation time; recreate the gMSA if a shorter interval is required, or verify that at least one authorized host is actively retrieving the password.
- **Unused accounts:** Remove any managed service accounts that are no longer in use. If no benign cause explains the stale password, treat the account as potentially compromised.

#### Scope and notes

- **Evaluated accounts:** Enabled group (`msDS-GroupManagedServiceAccount`), standalone (`msDS-ManagedServiceAccount`), and delegated (`msDS-DelegatedManagedServiceAccount`, Windows Server 2025) managed service accounts from the union of Maester's `ServiceAccounts` category and a read-only LDAP search (which also matches `msDS-ManagedPasswordInterval=*` and `msDS-HostServiceAccountBL=*` to catch hidden-class accounts, reported as `Unknown`). Disabled accounts are ignored.
- **gMSA rotation behavior:** A gMSA's `pwdLastSet` updates only when a domain controller computes the next password upon host retrieval after the interval expires; unused gMSAs or gMSAs created with `msDS-ManagedPasswordInterval > 90` are still reported.
- **Visibility limits:** Never-installed sMSAs with hidden `objectClass`, installed sMSAs hiding both `objectClass` and `msDS-HostServiceAccountBL` (since Maester's `ServiceAccounts` category contains only gMSAs), dMSAs hidden by their default security descriptor, and accounts hidden because the scanning identity lacks `List Contents` on the parent container (default mode) or lacks `List Object` on both the parent container and the object when List Object mode is enabled cannot be seen.
- **Fail-closed conditions:** Skips if `Computers` or `ServiceAccounts` fail to load or `Computers` is empty. Unreadable `userAccountControl`, unreadable `pwdLastSet` on an enabled account, a failed LDAP search, List Object mode (`dSHeuristics` third character = `1`), or missing `Configuration` data prevents a pass; see [Methodology](../METHODOLOGY.md) for the `Connect-Maester` credential caveat.

#### References

- [ANSSI Active Directory checkpoints: Managed service accounts with passwords unchanged for more than 90 days](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_password_change_msa_no_change_90)
- [Microsoft: Service accounts](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-service-accounts)
- [Microsoft: ms-DS-ManagedPasswordInterval attribute](https://learn.microsoft.com/windows/win32/adschema/a-msds-managedpasswordinterval)
- [Microsoft: How to disable automatic machine account password changes](https://learn.microsoft.com/troubleshoot/windows-server/windows-security/disable-machine-account-password)

<!--- Results --->

%TestResult%
