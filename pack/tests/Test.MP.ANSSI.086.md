This test checks that only privileged principals hold the `DS-Install-Replica` ("Add/Remove Replica In Domain") or `DS-Replication-Manage-Topology` ("Manage Replication Topology") extended rights on the roots of Active Directory naming contexts.

#### Why this matters

These two extended rights control who can promote a new domain controller or alter replication topology. An attacker holding `DS-Install-Replica` (`9923a32a-3607-11d2-b9be-0000f87a36b2`) or `DS-Replication-Manage-Topology` (`1131f6ac-9c07-11d1-f79f-00c04fc2dcd2`) on a partition root can attach a rogue domain controller or redirect replication traffic to intercept directory data.

#### Remediation

1. Remove unexpected entries granting `DS-Install-Replica`, `DS-Replication-Manage-Topology`, all extended rights, or Full Control from the flagged partition root using **ADSI Edit** or `dsacls`.
2. Restrict these rights to the ANSSI privileged set and Windows default principals (`Domain Admins`, `Enterprise Admins`, `Administrators`, `Enterprise Domain Controllers`, `Local System`, `Domain Controllers`, `Key Admins`, `Schema Admins`, etc.; see [Methodology](../METHODOLOGY.md#privileged-group-resolution)).
3. Verify that no delegation script or third-party tool re-applies these permissions later.

#### Scope and notes

- **Severity:** **Medium** (ANSSI warning / *point d'attention* grade 2, marked BETA).
- **Relationship to `MP.ANSSI.027`:** `MP.ANSSI.027` audits ownership, `DS-Replication-Get-Changes-All` (DCSync), and general rights on the same five partition roots (domain, Configuration, Schema, `DomainDnsZones`, `ForestDnsZones`); this test specifically adds `DS-Install-Replica` and `DS-Replication-Manage-Topology`. Full Control or all extended rights fail both checks, whereas `DS-Install-Replica` or `DS-Replication-Manage-Topology` alone fails only this check.
- **Evaluation details:** Evaluates extended-right ACEs (`0x100`) on the root object itself (child-only inherit ACEs are ignored, and earlier `Deny` ACEs for the same principal are subtracted). A default Windows Server 2022 or 2025 forest should pass (inferred from Microsoft's `Domain-DNS` documentation up to Windows Server 2012; not yet confirmed in a lab).
- **Not checked:** Conditional ACE conditions, permissions on `CN=Sites` or `CN=Partitions`, and members of non-privileged groups that hold the right.
- **Skipped / not-pass conditions:** Skips unconditionally if required directory data is missing or a search fails. If a root is unreadable/unparseable, indeterminate principals exist due to unreadable group memberships, or DNS partitions are not hosted on the target DC, the test skips **only when nothing else is found**; a confirmed `DS-Install-Replica` or `DS-Replication-Manage-Topology` grant still **fails** and lists the unassessed items.
- **Shared mechanics:** Privileged principal resolution, child-domain limits, and read-only LDAP fallback are documented in [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Security descriptor with replication permissions](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#warning_sd_repl_perm)
- [Microsoft: DS-Install-Replica extended right](https://learn.microsoft.com/windows/win32/adschema/r-ds-install-replica)
- [Microsoft: DS-Replication-Manage-Topology extended right](https://learn.microsoft.com/windows/win32/adschema/r-ds-replication-manage-topology)
- [Microsoft: Domain-DNS class, with its default security descriptor](https://learn.microsoft.com/windows/win32/adschema/c-domaindns)

<!--- Results --->

%TestResult%
