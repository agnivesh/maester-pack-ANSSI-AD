This test checks that every enabled server has authenticated itself within the last 90 days.

Servers must authenticate and change their password at least every 30 days. A server that has not authenticated for a long time is out of sync with the domain: its secrets and its state can no longer be trusted. Such a machine can also be a forgotten or abandoned server that nobody patches or monitors, and its computer account remains usable.

#### Remediation action

Out-of-sync servers must be either reinstalled or removed.

When reinstalling an out-of-sync server, take care not to introduce a new OWNER control path that exposes its computer account. To avoid this, use the `djoin` utility to provision the computer account.

#### How the test works

The test treats a computer account as a server when its `operatingSystem` attribute contains `Server`. It leaves out the domain controllers, which ANSSI-AD-020 checks, and the cluster accounts, the accounts with a service principal name that starts with `MSClusterVirtualServer/`. It ignores the disabled accounts. It fails when the `lastLogonTimestamp` attribute of an enabled server is more than 90 days old.

The `lastLogonTimestamp` attribute is replicated with a delay of up to 14 days by default, which
the limit of 90 days absorbs.

When no enabled server has a `lastLogonTimestamp`, the attribute is treated as unreadable: an
enabled server without it cannot be assessed. When at least one enabled server has a
`lastLogonTimestamp`, another server with an empty `lastLogonTimestamp` is treated as never having
authenticated: the test checks `pwdLastSet` (falling back to `whenCreated` if no password was set)
and reports the server as inactive if that date is older than 90 days or missing. The same
unreadable rule applies to a server whose `userAccountControl` was not returned, so that its
enabled state is unknown. Unassessed servers are never counted as active: when another server is
inactive, the test fails and gives their number and the names of at most ten; otherwise it is
skipped and gives the same.

A computer account without an `operatingSystem` value may be a server whose value the identity that
runs Maester cannot read, or a device that never fills the attribute, such as an appliance. The test
cannot tell them apart. Managed service accounts have no `operatingSystem` either; the group managed
ones that Maester returned are left out, and when any computer without an `operatingSystem` would
be listed, the test runs one LDAP search to leave out standalone and delegated managed service
accounts it can see (ANSSI-AD-048 explains what the search may miss). If that search fails, they stay in the table and the
result says so. When such a computer is not known to be disabled, is neither a domain
controller nor a cluster account, and its last logon is more than 90 days old or was not read, the
result gives the number of these computers and lists all of them in a table of their own, with the
date and the enabled state, so that you can check them by hand. The list is not shortened, because
whoever may create computer accounts could otherwise push a real server out of it. Beyond 10,000
rows, the table says how many it shows. They do not prevent a pass: a server that hides its
operating system is listed there, not reported as a finding. The test is skipped for them only when
no domain controller shows an `operatingSystem` either, because the identity then probably cannot
read the attribute and no server can be recognized. When a server is reported, the test fails in
every case.

The test is skipped when the computers or the domain controller entries could not be read, or when
no enabled server computer account is in the collected data.

Each row of the result table starts with the domain that holds the object, read from its distinguished name. A row without one shows the domain that was scanned.

In List Object mode (third character of `dSHeuristics` is 1, which is not the default), a server can be hidden from the search without a trace. When the mode is on, or Maester did not return the configuration, so that the mode is unknown, the test does not pass: it is skipped with that reason when it finds nothing wrong. When it finds something, it fails and says so in the result. When `dSHeuristics` returned no value, as by default, the test can still pass, and the result says that the mode could be on.

#### Related links

- [ANSSI Active Directory checkpoints: Inactive servers](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_password_change_inactive_servers)
- [Microsoft: Djoin](https://learn.microsoft.com/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/ff793312(v=ws.11))
- [Microsoft: ms-DS-Logon-Time-Sync-Interval attribute, the replication interval of lastLogonTimestamp](https://learn.microsoft.com/windows/win32/adschema/a-msds-logontimesyncinterval)

<!--- Results --->

%TestResult%
