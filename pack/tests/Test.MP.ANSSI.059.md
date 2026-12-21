Audits enabled server computer accounts (excluding domain controllers and cluster accounts) to ensure their `lastLogonTimestamp` is within the last `90` days.

#### Why this matters

Domain-joined servers are expected to authenticate and rotate their machine passwords regularly (every 30 days by default). A server that has not authenticated in over 90 days is out of sync with the domain or has been abandoned without patching or monitoring, while its computer account remains usable.

#### Remediation

Reinstall or remove out-of-sync servers. When reinstalling, use `djoin` for offline domain join provisioning so you do not introduce a new `OWNER` control path on the computer account.

#### Scope and notes

- **Server classification and exclusions:** Treats enabled computers whose `operatingSystem` contains `Server` as servers; excludes domain controllers (`MP.ANSSI.020`) and cluster accounts with `MSClusterVirtualServer/` SPNs (`MP.ANSSI.047`). The `90`-day threshold absorbs `lastLogonTimestamp`'s default 14-day replication delay.
- **Empty `lastLogonTimestamp` handling:** If *no* enabled server has `lastLogonTimestamp`, the attribute is treated as unreadable and the check skips. If at least one enabled server has it, any other server with an empty `lastLogonTimestamp` is treated as never having authenticated and is checked via `pwdLastSet` (falling back to `whenCreated`), failing if older than `90` days or missing.
- **Computers without `operatingSystem`:** Computers missing `operatingSystem` (excluding gMSAs, and excluding sMSAs/dMSAs via an LDAP query per `MP.ANSSI.048`—kept if that query fails) that are not known disabled, DCs, or cluster accounts and have `lastLogonTimestamp > 90` days or unreadable are listed in a separate unshortened table (capped at `10,000` rows with a count note) for manual review without failing the check—unless no DC shows `operatingSystem` either, in which case the check skips.
- **Fail-closed behavior:** Skips if computers or Configuration DC entries fail to load, if no enabled server is found, or if any server has unreadable `userAccountControl` (unless another server fails, in which case it fails and lists up to 10 unassessed names).
- **Shared collection mechanics:** Uses List Object mode checks as described in [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Inactive servers](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_password_change_inactive_servers)
- [Microsoft Learn: Djoin](https://learn.microsoft.com/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/ff793312(v=ws.11))
- [Microsoft Learn: ms-DS-Logon-Time-Sync-Interval attribute](https://learn.microsoft.com/windows/win32/adschema/a-msds-logontimesyncinterval)

<!--- Results --->

%TestResult%
