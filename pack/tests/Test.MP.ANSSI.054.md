This test checks that every domain controller replicates `SYSVOL` using DFS Replication (DFSR) rather than the legacy File Replication Service (NTFRS).

#### Why this matters

NTFRS is obsolete and exposes legacy administration interfaces on domain controllers. Windows Server 2019 and later also refuse to promote new domain controllers into a domain that still uses NTFRS for `SYSVOL`, blocking infrastructure upgrades and security updates.

#### Remediation

Migrate `SYSVOL` replication from NTFRS to DFSR using `dfsrmig` (`Start` > `Prepared` > `Redirected` > `Eliminated`), verifying each phase with `dfsrmig /getmigrationstate` before advancing—the `Eliminated` state cannot be rolled back.

If a domain controller in an already-migrated domain is missing its `SYSVOL` subscription, inspect its DFSR event log and `dfsrmig /getmigrationstate` output to repair replication.

#### Scope and notes

- **Evaluated objects & states:** Verifies that every DC computer account (writable and read-only) has `CN=SYSVOL Subscription,CN=Domain System Volume,CN=DFSR-LocalSettings`, and checks `msDFSR-Flags` on `CN=DFSR-GlobalSettings,CN=System` (`0` Start, `16` Prepared, `32` Redirected, `48` Eliminated—failing when the global state is `16` Prepared or `32` Redirected) and each DC's `CN=DFSR-LocalSettings` (fails on any state other than `48`, including transition states `64`–`144`; local `0` or missing is not judged because the object is shared across replication groups).
- **Native DFSR domains:** When `msDFSR-Flags` on `CN=DFSR-GlobalSettings` is absent or `0` (the no-state case), the test checks for NTFRS member objects under `CN=File Replication Service,CN=System`—failing if any exist and passing with a note if none are found.
- **Entra Kerberos exclusion:** When other DCs exist, an `AzureADKerberos` account is excluded if matched by SID via its SCP (`CN=900274c4-b7d2-43c8-90ee-00a9f650e335,CN=AzureAD,CN=System`).
- **Fail-closed behavior:** Audits only DCs in the scanned domain. Skips if computers, DCs, or subscriptions cannot be read, if a DC's `DistinguishedName` was not returned (leaving it unmatched to a subscription and unassessed, unless a missing subscription or unfinished migration is already found), if `CN=DFSR-GlobalSettings` or `CN=DFSR-LocalSettings` is missing or migration state is unreadable/unrecognized (unless a missing subscription or unfinished migration is already found, in which case the check fails and reports the gap), or if List Object mode prevents a clean pass. See [Methodology](../METHODOLOGY.md) for LDAP fallback, credential caveat, and List Object mode details.

#### References

- [ANSSI Active Directory checkpoints: SYSVOL replication through NTFRS](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_sysvol_ntfrs)
- [Microsoft Learn: Migrate SYSVOL replication from FRS to DFS Replication](https://learn.microsoft.com/windows-server/storage/dfs-replication/migrate-sysvol-to-dfsr)
- [Microsoft Learn: dfsrmig](https://learn.microsoft.com/windows-server/administration/windows-commands/dfsrmig)

<!--- Results --->

%TestResult%