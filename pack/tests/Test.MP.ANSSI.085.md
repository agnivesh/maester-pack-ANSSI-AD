This test checks that each Active Directory-integrated DNS zone is stored in only a single directory partition.

#### Why this matters

When the same DNS zone exists in multiple partitions (for example, both `CN=System` and `DomainDnsZones` or `ForestDnsZones`), DNS servers may load different copies, so it is unclear which copy answers, and the DNS server probably logs Event ID 4515.

#### Remediation

For each duplicated zone listed in the results:

1. Decide which partition should host the zone.
2. Back up the zone using `dnsmgmt.msc` or `dnscmd`.
3. Set the zone's replication scope in `dnsmgmt.msc` (Properties > General > Replication) to the target partition.
4. Manually delete the leftover zone copies from the other partitions.

#### Scope and notes

- **ANSSI classification:** Warning, Maester severity **Medium**.
- **Evaluated partitions & exclusions:** Compares zone names (case-insensitive) across `CN=System`, `DomainDnsZones`, `ForestDnsZones`, and custom application partitions held by the target DC. Excludes `RootDNSServers` (new Windows Server 2022 domains hold it in multiple partitions by default; Windows Server 2025 is unconfirmed), `CNF:` conflict objects, and `..` objects (deleted zones/trust anchors). A zone appearing twice in the same partition is not reported.
- **Multi-domain & lab baseline:** Only partitions held by the target DC are compared; run the pack against each domain or a DC holding the relevant partitions. A default Windows Server 2022 or 2025 domain should pass (inferred from defaults, not yet confirmed in a lab).
- **Fail-closed behavior:** Uses the pack's read-only LDAP fallback; skips when no duplicate is found and the DC does not hold `DomainDnsZones` or `ForestDnsZones`, `CN=Partitions` has missing names/classes, a partition is unreadable, no zones are found, an object's distinguished name cannot be read, or List Object mode may hide zones. When a duplicate is found, the test fails and also reports these doubts. See [Methodology](../METHODOLOGY.md) for LDAP fallback, credential caveat, and List Object mode details.

#### References

- [ANSSI Active Directory checklist: Duplicated DNS zones](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#warning_dnszone_duplicated_zones)
- [Microsoft Learn: Active Directory-Integrated DNS Zones](https://learn.microsoft.com/windows-server/identity/ad-ds/plan/active-directory-integrated-dns-zones)
- [Microsoft Learn: MS-DNSP](https://learn.microsoft.com/openspecs/windows_protocols/ms-dnsp/f97756c9-3783-428b-9451-b376f877319a)

<!--- Results --->

%TestResult%