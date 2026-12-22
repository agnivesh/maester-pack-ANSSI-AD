This test checks that only privileged principals hold ownership or dangerous permissions on the DFSR objects that control `SYSVOL` replication.

#### Why this matters

`SYSVOL` stores domain Group Policy Objects and logon scripts, replicated across domain controllers by DFS Replication (DFSR). An attacker who can modify DFSR replication objects can register a rogue replication member, alter `SYSVOL` content, and propagate malicious GPOs or scripts to every domain controller and domain-joined computer.

#### Remediation

Restore default permissions on the listed DFSR objects using ADSI Edit or `dsacls`. Any account that legitimately requires administrative control over these objects should itself be a member of an AdminSDHolder-protected privileged group.

If Exchange groups (`Exchange Trusted Subsystem`, `Exchange Windows Permissions`, `Organization Management`, `Exchange Servers`) appear in the results, apply the latest Exchange Cumulative Updates and evaluate migrating to Active Directory split permissions (see [Methodology](../METHODOLOGY.md)).

#### Scope and notes

- **Severity mapping:** Maester reports overall severity **Critical**; per-finding severities are **Critical (ANSSI 1)** for a non-privileged owner, `GenericAll`, `WriteDacl`, `WriteOwner`, `GenericWrite`, or `AllExtendedRights`, and **High (ANSSI 2)** for `CreateChild` and `WriteReplicationSetting` (creating child objects or writing replication-controlling attributes).
- **Evaluated objects:** `CN=Domain System Volume` under `CN=System` (and all descendants), plus `CN=DFSR-LocalSettings` and the `CN=Domain System Volume` subscriber/subscription under each DC computer account (other replication groups are excluded).
- **Expected principals & exclusions:** Excludes ANSSI privileged groups, Windows default principals (plus forest-root equivalents), and an RODC on its own local settings. An `AzureADKerberos` account is excluded from local DFSR checks only when matched by SID via its SCP (`CN=900274c4-b7d2-43c8-90ee-00a9f650e335,CN=AzureAD,CN=System`). Excludes inherit-only ACEs, denied rights (with container inheritance rules), and rights to create only `user`, `computer`, `group`, `contact`, or `organizationalUnit` child objects. Conditional ACEs are treated as active; conditional denies do not strip rights.
- **Not checked & fail-closed behavior:** Does not audit `SYSVOL` share/NTFS permissions or other DFSR groups. Indeterminate principals (e.g., hidden privileged group members) are listed separately up to 20 and skip rather than fail unless a confirmed finding exists. Skips if no DCs exist, List Object mode prevents a clean pass, or (when no confirmed finding is present) DFSR objects are missing (see `MP.ANSSI.054`) or objects/ACLs are unreadable (otherwise the check fails and reports the gap). See [Methodology](../METHODOLOGY.md) for LDAP fallback, credential caveat, privileged group resolution, List Object mode, and Exchange shared-permissions details.

#### References

- [ANSSI Active Directory checkpoints: Dangerous ACLs expose DFSR settings objects of the SYSVOL share](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_permissions_dfsr_sysvol)
- [Microsoft Learn: ms-DFSR-ReplicationGroup class](https://learn.microsoft.com/windows/win32/adschema/c-msdfsr-replicationgroup)
- [Microsoft Learn: ms-DFSR-LocalSettings class](https://learn.microsoft.com/windows/win32/adschema/c-msdfsr-localsettings)
- [Microsoft Learn: Split permissions in Exchange Server](https://learn.microsoft.com/exchange/permissions/split-permissions/split-permissions)

<!--- Results --->

%TestResult%