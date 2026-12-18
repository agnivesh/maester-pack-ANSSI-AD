This test checks that each DNS zone stored in Active Directory is stored in a single partition.

ANSSI lists this as a warning, not as a vulnerability. When the same zone exists in several partitions, it is unclear which copy the DNS server uses, and the copies can differ. The DNS server of the domain probably logs event 4515 for these zones.

A zone stored in Active Directory can be in the domain partition under `CN=MicrosoftDNS,CN=System` (the place of zones created under Windows 2000), in the `DomainDnsZones` partition of the domain, in the `ForestDnsZones` partition of the forest, or in an application partition that the organization created.

#### Remediation action

For each zone in the result:

1. Choose the partition where the zone must be stored.
2. Back up the zone, for example with `dnsmgmt.msc` or `dnscmd`.
3. Set the replication scope of the zone in `dnsmgmt.msc` (Properties, General, Replication) to that partition.
4. Delete the copies in the other partitions by hand.

A zone with the same name may legitimately exist in the `DomainDnsZones` partitions of different domains. This test compares the partitions of the domain that was scanned, as the domain controller holds them.

#### How the test works

The pack reads the zones itself, as the identity that runs Maester, on the domain controller and with the TLS mode of Maester's connection (the result names that identity). It reads the objects below `CN=MicrosoftDNS` of `CN=System`, `DomainDnsZones` and `ForestDnsZones`, whichever of them the domain controller holds, and of the other application partitions of the forest that it holds. The directory does not mark which application partitions hold DNS zones, so all of them are searched.

The name of a zone and its partition are read from the distinguished name. Names are compared without regard to case. The test fails when a name is in two or more partitions. A name twice in one partition is not reported.

An object that hides its class is judged by its place and its name too: it may be a zone.

Not judged, and counted in the result:

- Conflict objects, whose name has a `CNF:` part. Replication makes them when two domain controllers create the same name. They are not zones in a second partition.
- The `RootDNSServers` object, which holds the root hints. It is not a zone.
- Objects whose name starts with two dots, such as trust anchors and zones that the DNS server deleted and keeps.

These three exclusions are decisions of the pack, not wording of ANSSI. They do not hide a real duplicate of a zone that has a name of its own. A run on a new Windows Server 2022 domain with one domain controller returned two `RootDNSServers` objects, so a default Windows Server 2022 holds it in more than one partition; without this exclusion the test would report it as a duplicate. Whether Windows Server 2025 does the same is not confirmed.

The test is skipped when it finds nothing but part of the zones was not compared:

- the domain controller does not hold `DomainDnsZones` or `ForestDnsZones`;
- an object of `CN=Partitions` was returned without its name or class, so a partition may have been missed;
- a partition could not be read, or an object has a distinguished name the pack cannot read;
- no zone was found at all, or only objects of the three kinds above: the identity may lack read access, or DNS may not be stored in Active Directory;
- List Object mode (third character of `dSHeuristics`) may hide a zone from the search, or Maester did not return the configuration.

When a duplicate is found, the test fails and also gives these doubts.

A new Windows Server 2022 or 2025 domain with DNS has one zone per name, so the test passes. This is inferred from the defaults and is not yet confirmed in a lab. The partitions of other domains of the forest and the partitions that this domain controller does not hold are not compared: run the pack against each domain, or against a domain controller that holds the partitions you need.

#### Related links

- [ANSSI Active Directory checklist: Duplicated DNS zones](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#warning_dnszone_duplicated_zones)
- [Microsoft MS-DNSP, the page that ANSSI cites](https://learn.microsoft.com/openspecs/windows_protocols/ms-dnsp/f97756c9-3783-428b-9451-b376f877319a)
- [Microsoft Learn: Active Directory-Integrated DNS Zones](https://learn.microsoft.com/windows-server/identity/ad-ds/plan/active-directory-integrated-dns-zones)

<!--- Results --->

%TestResult%
