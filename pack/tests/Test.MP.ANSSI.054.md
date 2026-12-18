This test checks that every domain controller replicates the SYSVOL share with the Distributed File System Replication (DFSR) service and not with the obsolete File Replication Service (NTFRS).

The NTFRS protocol is obsolete and exposes unnecessary additional administration interfaces on the domain controllers. Recent Windows Server versions have dropped support for NTFRS altogether, which blocks the upgrade of an infrastructure that has not migrated to DFSR: a Windows Server 2019 or later server cannot be promoted in a domain that still replicates SYSVOL with NTFRS.

#### Remediation action

Use DFSR to replicate shares, including SYSVOL. Migrate SYSVOL replication from NTFRS to DFSR with the `dfsrmig` tool, from the Start state through the Prepared and Redirected states to the Eliminated state. The elimination cannot be rolled back, so complete the previous states and check them with `dfsrmig /getmigrationstate` first.

A domain controller listed in the result without a subscription can also have a broken DFSR configuration in a domain that was already migrated. Check its DFSR event log and the `dfsrmig /getmigrationstate` output.

#### How the test works

A domain controller that replicates SYSVOL with DFSR has a subscription object, `CN=SYSVOL Subscription,CN=Domain System Volume,CN=DFSR-LocalSettings`, below its computer account. The test finds the computer accounts of the domain controllers, writable and read-only, and fails when at least one of them has no such object.

The subscriptions alone do not show the end of the migration: they exist in the Prepared and Redirected states while NTFRS still replicates SYSVOL. The test therefore reads, with the pack's own search and the identity that runs Maester, the migration state that `dfsrmig` stores in the directory. The global state is the `msDFSR-Flags` attribute of `CN=DFSR-GlobalSettings,CN=System`: Start 0, Prepared 16, Redirected 32, Eliminated 48. The local state of each domain controller is the `msDFSR-Flags` of its `CN=DFSR-LocalSettings` object, with the transition states 64 to 144. The test fails when the global state is Prepared or Redirected, and when a domain controller is in any state but Eliminated. It names the object, the state and the value.

A domain created with DFS Replication was never migrated. Microsoft does not document what such a domain holds in `msDFSR-Flags`. When the global value is missing or 0, the test looks for the member objects that NTFRS keeps below `CN=File Replication Service,CN=System` (Microsoft: they exist in every state but Eliminated). With members it fails. Without any, it passes and says that the domain records no migration state, which is also what a domain with a removed state looks like. A local value of 0 or none is not judged, because the attribute is shared by every DFS replication group.

Only the domain controllers of the domain that was collected are evaluated. The test is skipped when the computers, the domain controller entries or the DFS Replication subscriptions could not be read, or when no domain controller computer account is in the collected data. It is also skipped when every subscription exists but the pack could not read the migration state (including when `CN=DFSR-GlobalSettings` or a domain controller's `CN=DFSR-LocalSettings` is missing or unreadable, because it cannot tell that NTFRS is gone), and when a value of `msDFSR-Flags` is not one of the states above. A failure for a missing subscription is reported even when the migration state could not be read, and an unfinished migration is reported whenever its state was read.

A domain controller whose distinguished name was not returned cannot be matched with a subscription and is not assessed. The test fails when another domain controller has no subscription or the migration is not finished, and gives the number of controllers it could not assess; otherwise it is skipped with that number.

The Microsoft Entra Kerberos server object (`AzureADKerberos`), which looks like a read-only domain controller without an entry in the sites and has no SYSVOL share, is left out when the domain has other domain controllers. It is recognized by its SID from its connection point (`CN=900274c4-b7d2-43c8-90ee-00a9f650e335,CN=AzureAD,CN=System`), never by its name, and is named in the result. When the LDAP search fails or the domain or candidate account SID cannot be read, the account is still judged and the result says so; if no usable matching connection point is found, it remains in scope without a separate note.

Each row of the result table starts with the domain that holds the object, read from its distinguished name. A row without one shows the domain that was scanned.

In List Object mode (third character of `dSHeuristics` is 1, which is not the default), a domain controller can be hidden from the search without a trace. When the mode is on, or Maester did not return the configuration, so that the mode is unknown, the test does not pass: it is skipped with that reason when it finds nothing wrong. When it finds something, it fails and says so in the result. When `dSHeuristics` returned no value, as by default, the test can still pass, and the result says that the mode could be on.

#### Related links

- [ANSSI Active Directory checkpoints: SYSVOL replication through NTFRS](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_sysvol_ntfrs)
- [Microsoft: Migrate SYSVOL replication from FRS to DFS Replication](https://learn.microsoft.com/windows-server/storage/dfs-replication/migrate-sysvol-to-dfsr)
- [Microsoft: dfsrmig](https://learn.microsoft.com/windows-server/administration/windows-commands/dfsrmig)
- [Microsoft: Verifying the State of SYSVOL Migration](https://learn.microsoft.com/previous-versions/windows/it-pro/windows-server-2008-r2-and-2008/dd639789(v=ws.10))
- [Microsoft: SYSVOL Migration States](https://learn.microsoft.com/previous-versions/windows/it-pro/windows-server-2008-r2-and-2008/dd641052(v=ws.10))
- [Microsoft: SYSVOL DFSR migration fails after you in-place upgrade a domain controller to Windows Server 2019](https://learn.microsoft.com/troubleshoot/windows-server/networking/sysvol-dfsr-migration-fails-after-in-place-upgrade)

<!--- Results --->

%TestResult%
