Audits enabled server computer accounts (excluding domain controllers and cluster accounts) to ensure their `lastLogonTimestamp` is within the last `90` days.

#### Why this matters

Domain-joined servers are expected to authenticate and rotate their machine passwords regularly (every 30 days by default). A server that has not authenticated in over 90 days is out of sync with the domain or has been abandoned without patching or monitoring, while its computer account remains usable.

#### Remediation

Reinstall or remove out-of-sync servers. When reinstalling, use `djoin` for offline domain join provisioning so you do not introduce a new `OWNER` control path on the computer account.

#### Scope and notes

- **Server classification and exclusions:** Treats enabled computers whose `operatingSystem` contains `Server` as servers; excludes domain controllers (`MP.ANSSI.020`) and cluster accounts with `MSClusterVirtualServer/` SPNs (`MP.ANSSI.047`). The `90`-day threshold absorbs `lastLogonTimestamp`'s default 14-day replication delay.
- **Empty `lastLogonTimestamp` handling:** If *no* classified server (including disabled servers) has `lastLogonTimestamp`, the attribute is treated as unreadable and the check skips (unless another finding—none here—would fail). If at least one classified server has `lastLogonTimestamp`, any enabled server with an empty `lastLogonTimestamp` is treated as never having authenticated and is checked via `pwdLastSet` (falling back to `whenCreated`), failing if older than `90` days or missing.
- **Computers without `operatingSystem`:** Computers missing `operatingSystem` (excluding gMSAs, and excluding standalone and delegated MSAs that the pack's LDAP query can see—kept if that query fails; see `MP.ANSSI.048` for accounts the search may miss) that are not known disabled, DCs, or cluster accounts and have `lastLogonTimestamp > 90` days or unreadable are listed in a separate unshortened table (capped at `10,000` rows with a count note) for manual review without failing the check—unless no DC shows `operatingSystem` either, in which case the check skips.
- **Fail-closed behavior:** Skips if `Computers` or `DomainControllers` fail to load, or if no enabled server is found. If `Configuration` is missing, List Object mode is active, or any server has unreadable `userAccountControl` (or `lastLogonTimestamp` when unreadable), the check skips when no inactive servers are found; confirmed inactive servers still fail and note the gap (listing up to 10 unassessed names).
- **Shared collection mechanics:** Uses List Object mode checks as described in [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Inactive servers](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_password_change_inactive_servers)
- [Microsoft Learn: Djoin](https://learn.microsoft.com/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/ff793312(v=ws.11))
- [Microsoft Learn: ms-DS-Logon-Time-Sync-Interval attribute](https://learn.microsoft.com/windows/win32/adschema/a-msds-logontimesyncinterval)

<!--- Results --->

%TestResult%
