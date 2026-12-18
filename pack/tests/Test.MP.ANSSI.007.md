This test checks that no domain controller, writable or read-only, runs an operating system for which Microsoft no longer publishes security updates.

Domain controllers hold the secrets of every account in the domain and are the most sensitive systems of an Active Directory. When Microsoft stops publishing security updates for an operating system, any new vulnerability found in it stays exploitable. An attacker who takes over one such domain controller can read or change the whole directory.

#### Remediation action

Migrate the obsolete domain controllers as soon as possible, preferably to the latest version of Windows Server. Add new domain controllers running a supported version, move the Flexible Single Master Operations (FSMO) roles to them, then demote and remove the obsolete ones.

Microsoft sells Extended Security Updates (ESU) for some versions after their end of support. ESU is a paid, time-limited program and a stop-gap for the migration, not a supported state: the test still reports these versions.

#### How the test works

The test finds the computer accounts of the domain controllers: the accounts whose primary group is Domain Controllers or Read-only Domain Controllers, and the accounts referenced by a domain controller entry of the configuration partition. It reads the `operatingSystem` attribute of each account and compares it with a table of Windows versions and their end of extended support, taken from the Microsoft Lifecycle pages. A domain controller fails when the end date of its version is before today.

| Version | Last day of security updates |
| --- | --- |
| Windows 2000 | 2010-07-13 |
| Windows Server 2003 | 2015-07-14 |
| Windows Server 2008 and 2008 R2 | 2020-01-14 |
| Windows Server 2012 and 2012 R2 | 2023-10-10 |
| Semi-Annual Channel (`Windows Server Standard` or `Datacenter`, no year) | 2022-08-09 |
| Windows Server Annual Channel 23H2 | 2025-10-24 |
| Windows Server 2016 | 2027-01-12 |
| Windows Server 2019 | 2029-01-09 |
| Windows Server 2022 | 2031-10-14 |
| Windows Server 2025 | 2034-11-14 |

Because the dates are compared with the current date, a version starts failing the day after its end date without any change to the test.

Windows Server Annual Channel 23H2 stores the name of Windows Server 2022 in `operatingSystem`,
for example `Windows Server 2022 Datacenter`. The test reads a domain controller as 23H2 when its
`operatingSystemVersion` attribute holds build 25398, for example `10.0 (25398)`. Microsoft lists
only the display version 23H2: the build number is Maester's reading, taken from third-party
sources.

A domain controller whose `operatingSystem` is empty, or is not a Windows version in the table,
cannot be assessed, because its support status cannot be told from the collected data. The test
never passes while such a controller exists: it fails when another controller is obsolete and gives
the number of controllers that could not be assessed, and it is skipped otherwise.

Only the domain controllers of the domain that was collected are evaluated. The test is skipped when
the computer accounts or the domain controller entries of the configuration partition were not
returned by the domain controller, and when no domain controller computer account is in the
collected data.

Microsoft Entra Kerberos (cloud Kerberos trust) creates a computer account that looks like a
read-only domain controller with no server behind it, no operating system and no entry in the sites.
When such a candidate exists alongside other controllers, the pack reads the documented service
connection point (`CN=900274c4-b7d2-43c8-90ee-00a9f650e335,CN=AzureAD,CN=System`) and leaves the
account out only when its SID matches (never by name), naming it in the result. If the LDAP
search fails or the domain or candidate account SID cannot be read, the account remains in scope
and the result says it could not be identified; if no usable matching connection point is found,
it also remains in scope without a separate note.

Each row of the result table starts with the domain that holds the object, read from its distinguished name. A row without one shows the domain that was scanned.

In List Object mode (third character of `dSHeuristics` is 1, which is not the default), a domain controller can be hidden from the search without a trace. When the mode is on, or Maester did not return the configuration, so that the mode is unknown, the test does not pass: it is skipped with that reason when it finds nothing wrong. When it finds something, it fails and says so in the result. When `dSHeuristics` returned no value, as by default, the test can still pass, and the result says that the mode could be on.

#### Related links

- [ANSSI Active Directory checkpoints: Domain controllers with an obsolete operating system](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_dc_obsolete)
- [Microsoft Lifecycle: Windows Server](https://learn.microsoft.com/lifecycle/products/)
- [Microsoft Lifecycle: Windows Server 2016](https://learn.microsoft.com/lifecycle/products/windows-server-2016)
- [Microsoft Lifecycle: Windows Server 20H2, the last Semi-Annual Channel release][sac-end]
- [Microsoft Lifecycle: end of support in 2025, including Annual Channel 23H2][ac-end]
- [Microsoft Learn: Windows Server servicing channels][channels]

[sac-end]: https://learn.microsoft.com/lifecycle/announcements/windows-server-20h2-retiring
[ac-end]: https://learn.microsoft.com/lifecycle/end-of-support/end-of-support-2025
[channels]: https://learn.microsoft.com/windows-server/get-started/servicing-channels-comparison

<!--- Results --->

%TestResult%
