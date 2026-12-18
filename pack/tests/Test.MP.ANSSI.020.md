This test checks that every domain controller, writable or read-only, has authenticated itself within the last 45 days.

Domain controllers must authenticate and change their password at least every 30 days. A domain controller that has not authenticated for a long time is out of sync with the domain: it no longer replicates, and its secrets and its state can no longer be trusted. Such a machine can also be a forgotten or abandoned domain controller that nobody patches or monitors.

#### What ANSSI says and how it rates the risk

ANSSI states that domain controllers must authenticate and change their password at least every 30 days. One that has not authenticated for more than 45 days is out of sync and must be reinstalled or removed.

ANSSI rates it level 1, and Maester rates it Critical to match: an out-of-sync domain controller's secrets and state can no longer be trusted, so it is treated with level 1 urgency.

#### Remediation action

Out-of-sync domain controllers must be either reinstalled or removed.

When reinstalling an out-of-sync domain controller, take care not to introduce a new OWNER control path that exposes its computer account. To avoid this, use the `djoin` utility to provision the computer account.

#### How the test works

The test finds the computer accounts of the domain controllers: the accounts whose primary group is Domain Controllers or Read-only Domain Controllers, and the accounts that a domain controller entry of the configuration partition points to through its server reference. It fails when the `lastLogonTimestamp` attribute of an account is more than 45 days old.

It checks disabled accounts too: ANSSI's checkpoint does not exclude them. The result table shows
whether each account is enabled, or `Unknown` when its enabled state was not read (its
`userAccountControl` could not be read); that state does not change the verdict.

The `lastLogonTimestamp` attribute is replicated with a delay of up to 14 days by default. The limit
of 45 days absorbs this delay and the default change of the password every 30 days. The age in days
is the number of whole days elapsed.

A domain controller account cannot be assessed when it has no `lastLogonTimestamp`, which does not
tell how long the controller has been inactive. The test never passes while such an account exists:
it fails when another domain controller is inactive and gives the number of accounts that could not
be assessed, and it is skipped otherwise.

Only the domain controllers of the domain that was collected are evaluated.

The test is skipped when the computer accounts or the domain controller entries of the configuration
partition were not returned by the domain controller, and when no domain controller computer account
is in the collected data.

Microsoft Entra Kerberos (cloud Kerberos trust) creates a computer account that looks like a
read-only domain controller with no server behind it, never logs on and has no entry in the sites.
When such a candidate exists alongside other controllers, the pack reads the documented service
connection point (`CN=900274c4-b7d2-43c8-90ee-00a9f650e335,CN=AzureAD,CN=System`) and leaves the
account out only when its SID matches (never by name), naming it in the result. If the LDAP
search fails or the domain or candidate account SID cannot be read, the account is judged as a
domain controller and the result says so; if no usable matching connection point is found, it
remains in scope without a separate note.

Each row of the result table starts with the domain that holds the object, read from its distinguished name. A row without one shows the domain that was scanned.

In List Object mode (third character of `dSHeuristics` is 1, which is not the default), a domain controller can be hidden from the search without a trace. When the mode is on, or Maester did not return the configuration, so that the mode is unknown, the test does not pass: it is skipped with that reason when it finds nothing wrong. When it finds something, it fails and says so in the result. When `dSHeuristics` returned no value, as by default, the test can still pass, and the result says that the mode could be on.

#### Related links

- [ANSSI Active Directory checkpoints: Inactive domain controllers](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_password_change_inactive_dc)
- [Microsoft: Djoin](https://learn.microsoft.com/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/ff793312(v=ws.11))
- [Microsoft: ms-DS-Logon-Time-Sync-Interval attribute, the replication interval of lastLogonTimestamp](https://learn.microsoft.com/windows/win32/adschema/a-msds-logontimesyncinterval)

<!--- Results --->

%TestResult%
