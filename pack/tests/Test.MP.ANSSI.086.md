This test checks that only privileged principals hold the rights to install a replica and to manage the replication topology on the roots of the naming contexts.

Two extended rights decide who can add a domain controller or change how the domain controllers replicate: `DS-Install-Replica` ("Add/Remove Replica In Domain", `9923a32a-3607-11d2-b9be-0000f87a36b2`) and `DS-Replication-Manage-Topology` ("Manage Replication Topology", `1131f6ac-9c07-11d1-f79f-00c04fc2dcd2`). A principal that holds one of them on a partition can attach a rogue domain controller or redirect replication.

ANSSI lists this as a warning (point d'attention, grade 2, marked BETA), not as a vulnerability, and says it may become a blocking point. The test has the Maester severity Medium. ANSSI-AD-027 judges the other rights on the same roots (full control, change permissions, replicating the secrets, and so on); this test adds these two.

#### Severity levels

| Condition | ANSSI level | Maester severity |
| --- | --- | --- |
| A principal outside the privileged set holds one of the two rights, or all extended rights, on a naming context root | 2 (warning) | Medium |

A passing result has the severity Medium too.

#### Remediation action

Remove the entries listed in the result from the root of the partition, for example with ADSI Edit or `dsacls`. Only the administrators of the domain and of the forest and the domain controllers (Enterprise Domain Controllers) need these rights. Check later that the right does not come back from a delegation tool or a script.

#### How the test works

The test reads the same objects as ANSSI-AD-027 and judges them with the same privileged set: the roots of the domain, the configuration and the schema, and the DNS partitions (DomainDnsZones and ForestDnsZones) that the domain controller holds. It asks the same questions about who is expected:

- the accounts and groups that ANSSI's checklist calls privileged, with their members, and the principals to which Windows gives rights by default (Local System, Enterprise Domain Controllers, Administrators, Domain Admins and others), as ANSSI-AD-022 and ANSSI-AD-027 do;
- in a child domain, the Domain Admins, Enterprise Admins and the other groups of the forest root, recognized by their SID.

For each root, it looks at the entries that grant an extended right (access mask bit `0x100`) to someone else. An entry counts when it carries one of the two GUIDs, when it has no object type (all extended rights: it holds both), or when it grants full control. An entry with another object type holds neither right, and a deny entry for the same principal in front of an allow entry takes the right away. A deny entry that holds only the generic bit for full control (`0x10000000`), which the usual tools do not write, is not weighed against a single right: the test can then report more than needed, never less. The owner of the root is not judged here: ANSSI-AD-027 does that.

Microsoft documents `DS-Install-Replica` as applying to the domain object class (Domain-DNS). The default descriptor of that class gives `DS-Replication-Manage-Topology` to Enterprise Domain Controllers and Administrators and does not mention `DS-Install-Replica`. A default Windows Server 2022 or 2025 forest should therefore pass. This is inferred from Microsoft's documentation, which covers the classes up to Windows Server 2012, and has not yet been confirmed in a lab.

The two tests do not contradict each other. An entry for all extended rights or full control by an unexpected principal fails both. An entry for one of the two rights alone fails this test and not ANSSI-AD-027, which has no row for it. A right to replicate the secrets (`DS-Replication-Get-Changes-All`) fails ANSSI-AD-027 and not this test.

The searches use the domain controller and the TLS mode of Maester's connection, send the LDAP SD flags control set to owner, group and DACL (never the SACL), and bind with no credential, as the identity that runs Maester. The result names that identity. When Maester was given a credential, the pack cannot use it: it reads as the identity that runs Maester, whose read access can differ, and the result says so.

Some things are not checked:

- the conditions of an entry with a condition: it is read as if the condition were met;
- the rights on other objects, such as the Sites container or the Partitions container;
- who holds the rights through a group that ANSSI does not list as privileged: the group is reported as the holder.

The test does not pass on data it could not read:

- A root that is not found, hides its class or permissions, or cannot be parsed is not assessed. When the test finds nothing else, it is skipped and gives the number and the reasons. When it finds a right anyway, it fails and gives them in the result.
- A DNS partition that the domain controller does not hold is named as not assessed.
- A principal outside the privileged set may still be privileged when something that concerns it was not read. Its rights are then listed in a table of their own, and the test is skipped when it finds nothing else, as in ANSSI-AD-027.
- The test is skipped when the domain, the users, the computers or the groups were not read, when the RootDSE does not name the partitions, or when a search fails (the result gives the error).

#### Related links

- [ANSSI Active Directory checkpoints: Security descriptor with replication permissions](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#warning_sd_repl_perm)
- [Microsoft: DS-Install-Replica extended right](https://learn.microsoft.com/windows/win32/adschema/r-ds-install-replica)
- [Microsoft: DS-Replication-Manage-Topology extended right](https://learn.microsoft.com/windows/win32/adschema/r-ds-replication-manage-topology)
- [Microsoft: Domain-DNS class, with its default security descriptor](https://learn.microsoft.com/windows/win32/adschema/c-domaindns)

<!--- Results --->

%TestResult%
