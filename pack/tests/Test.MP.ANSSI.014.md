This test checks that the DNS zones stored in Active Directory accept only secure dynamic updates.

With dynamic updates, computers register and refresh their own DNS records. When a zone accepts "nonsecure and secure" updates (`ZONE_UPDATE_UNSECURE`), any device on the network can add a record or replace an existing one without authenticating. An attacker can then point a well-known name, such as a file server, a proxy or an administration console, to a machine of their own and wait for users and administrators to connect and hand over their credentials. With "secure only", a record can be changed only by an authenticated account that has the right to do so.

#### Severity levels

| Condition | ANSSI level | Maester severity |
| --- | --- | --- |
| The zone of the domain, or an `_msdcs` zone (which locates the domain controllers), accepts nonsecure updates | 1 | Critical |
| Any other zone stored in Active Directory accepts nonsecure updates | 3 | Medium |

A passing result is reported with the most severe level the test can raise, Critical.

#### Remediation action

Set each zone listed in the results to accept secure dynamic updates only, in the DNS Manager console (zone properties, General tab, Dynamic updates: Secure only) or with:

```
dnscmd <servername> /Config <zone> /AllowUpdate 2
```

The setting is stored in Active Directory, so changing it on one DNS server applies to all servers that load the zone.

#### How the test works

Maester does not collect the DNS zones, so the pack reads them itself with read-only LDAP searches
for the `dnsZone` objects, attributes `name`, `objectClass` and `dNSProperty`, under:

- `CN=System` of the domain naming context, where older zones are kept;
- the DomainDnsZones partition of the domain and the ForestDnsZones partition of the forest, when
  the domain controller holds them (it lists them in the `namingContexts` of its RootDSE);
- every other application partition of the forest that the domain controller holds: Windows DNS
  can also store zones in custom application partitions, and the directory does not mark which
  partitions hold DNS zones. The application partitions are found as Microsoft documents it: the
  `crossRef` objects of `CN=Partitions` of the configuration partition (attributes `nCName`,
  `systemFlags` and `Enabled`) whose `systemFlags` has `FLAG_CR_NTDS_NC` and not
  `FLAG_CR_NTDS_DOMAIN`, the configuration and schema partitions left out. A `crossRef` whose
  `Enabled` is FALSE is not in use and is left out. The DomainDnsZones partitions of other
  domains are left out too: their zones belong to those domains;
- a partition whose `crossRef` was returned without `systemFlags`, when the domain controller
  holds it: its type is unknown. An administrator can add a `crossRef` for a partition outside
  the forest.

A filter on the class alone would miss a zone that hides its class: Active Directory treats a value
the identity cannot read as absent, in the filter too. Windows DNS keeps its zones directly below
`CN=MicrosoftDNS` of `CN=System` or of the partition, so the searches also find this container
(filter `(|(objectClass=dnsZone)(name=MicrosoftDNS))`), and a second search, one level deep, reads
the class of every object directly below it with `(objectClass=*)`, which is true for every object.
Containers of that name in other places are not searched.
The DNS records are not read. The `crossRef` objects are found in the same way: every object of
`CN=Partitions` is read and the class is checked afterwards.

For each zone the test decodes the `dNSProperty` values as Microsoft documents them (MS-DNSP
2.3.2.1) and reads the zone type (`DSPROPERTY_ZONE_TYPE`) and the dynamic update setting
(`DSPROPERTY_ZONE_ALLOW_UPDATE`: 0 none, 1 nonsecure and secure, 2 secure only). Only primary zones
are judged, since they are the ones that accept updates; stub zones, conditional forwarders and
secondary zones stored in Active Directory are left out. The test fails when a primary zone has 1.
The zone of the domain and the `_msdcs` zones are found by name.

Three kinds of object below a `MicrosoftDNS` container are no zone to judge. They are left out, and the result says how many of each, for example "Left out: 2 RootDNSServers object(s)." The same rule is used by the test for zones stored twice (MP.ANSSI.085):

- `RootDNSServers`, which holds the root hints. It has no zone type or update setting. A new Windows Server 2022 domain returned two of them. A run on such a domain was skipped with "zones whose class, type or dynamic update setting could not be read" for one object; the result did not name it, so `RootDNSServers` is the likely cause and not a proven one.
- Conflict objects, whose name has a `CNF:` part, made by replication when two domain controllers create the same name. Microsoft says that the directory keeps the object with the original name, and that a conflict copy has to be renamed before it can serve as the zone. The pack therefore judges the zone that has its own name and does not judge the conflict copy. Microsoft's page does not state that the DNS server never loads a conflict copy, so this is an inference.
- Objects whose name starts with two dots, which the DNS server uses for deleted zones and trust anchors.

The searches use the same domain controller and the same TLS mode as Maester's connection, and bind
with no credential, as the identity that runs Maester. The result names that identity. When Maester
was given a credential, the pack cannot use it: it reads as the identity that runs Maester, whose
read access can differ, and the result says so.

Some things are not checked:

- the other properties of the zones: ANSSI names `DSPROPERTY_ZONE_ALLOW_UPDATE` as its example of a
  misconfigured property, and its recommendation covers that property only;
- zones that are not stored in Active Directory (file-backed primary or secondary zones on a DNS
  server);
- the permissions on the zones and their records;
- a zone that hides its class and is not directly below one of these containers, or whose container
  hides its name: no search shows it. Only those who control the container, such as DnsAdmins, can
  hide its name. The passing result states this limit;
- zones of other domains of the forest stored in their own domain partition;
- custom application partitions, and partitions whose type was not returned, that the domain
  controller does not hold. The directory does not say whether they hold DNS zones, so they do not
  prevent a verdict: the result names them, and the test can pass while a zone in one of them
  accepts nonsecure updates. To check them, run the test against a domain controller that holds
  them.

The test does not pass on data it could not read:

- If the domain, its DNS name or the RootDSE was not read, no `crossRef` is visible (every forest
  holds them), or the search of `CN=System`, DomainDnsZones, ForestDnsZones or `CN=Partitions`
  fails, the test is skipped and gives the error or the reason.
- Each custom partition that the domain controller holds is searched on its own. When that search
  fails, the zones of the partition are not assessed, and the error is given.
- When the search for objects that hide their class below a `MicrosoftDNS` container fails, the zones
  already found are judged, and the error is given.
- The DomainDnsZones partition of the domain or the ForestDnsZones partition of the forest cannot
  be read on a domain controller that does not hold it. Run the test against a domain controller
  that is a DNS server for both.
- A `crossRef` returned without its `nCName`, a mandatory attribute, or an object of `CN=Partitions`
  that hides its class, may stand for a partition that holds DNS zones.
- An object directly below one of the `MicrosoftDNS` containers that hides its class may be a zone. It is counted
  with the zones that could not be read. By default everyone can read the class of a zone, so a
  default installation has none.
- A search finds every object of a container on which the identity has the List Contents right. In
  List Object mode (third character of `dSHeuristics` is 1, which is not the default), whoever
  controls an object can hide it from an identity without that right, and nothing shows that it is
  missing. The mode is unknown when Maester did not return the configuration, which prevents a pass
  too. When `dSHeuristics` returns no value, as by default, the result says so: an attribute
  that is not readable looks the same.
- A zone whose type is missing, or a primary zone whose dynamic update setting is missing, holds no
  data (MS-DNSP gives no default for it) or has another value, cannot be assessed. The result names
  these zones, up to 10, then "and N more", so that an administrator can find them. A type property
  without data means a primary zone, the default MS-DNSP gives.
- When no zone is found at all, the identity may lack read access, or DNS may not be stored in
  Active Directory. A domain where only `RootDNSServers` or other objects that are no zone were
  returned does not pass: no zone was assessed.

In the last eight cases the test is skipped and says what was not assessed, unless it finds a zone
that accepts nonsecure updates: it then fails and says what was not assessed in the result.

Each row of the result table starts with the domain that holds the zone, read from its
distinguished name. A custom partition belongs to no domain: the row of a zone held in one starts
with the distinguished name of the partition.

#### Related links

- [ANSSI Active Directory checkpoints: Misconfigured DNS zones](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_dnszone_bad_prop)
- [Microsoft Learn: Enumerating application directory partitions in a forest](https://learn.microsoft.com/windows/win32/ad/enumerating-application-directory-partitions-in-a-forest)
- [Microsoft Learn: Referrals, external cross references](https://learn.microsoft.com/windows/win32/ad/referrals)
- [Microsoft Learn: MS-ADTS, Access Checks](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/8271b44d-a755-4872-a762-1ac57152099d)
- [Microsoft Learn: MS-ADTS, Checking Object Visibility](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/4a7705f7-c61e-4020-86a7-41a44fb233e5)
- [Microsoft Learn: DNS zones are CNF or conflict mangled in Active Directory](https://learn.microsoft.com/troubleshoot/windows-server/networking/dns-records-not-present)
- [Microsoft Learn: MS-DNSP, dnsProperty](https://learn.microsoft.com/openspecs/windows_protocols/ms-dnsp/445c7843-e4a1-4222-8c0f-630c230a4c80)
- [Microsoft Learn: MS-DNSP, Property Id](https://learn.microsoft.com/openspecs/windows_protocols/ms-dnsp/3af63871-0cc4-4179-916c-5caade55a8f3)

<!--- Results --->

%TestResult%
