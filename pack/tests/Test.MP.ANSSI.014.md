This test checks that Active Directory-integrated DNS zones accept only secure dynamic updates.

#### Why this matters

When an AD-integrated DNS zone allows nonsecure and secure dynamic updates (`ZONE_UPDATE_UNSECURE`), any unauthenticated device on the network can register or overwrite DNS records. An attacker can redirect well-known internal names (file servers, proxies, management consoles, or domain controller `_msdcs` records) to a rogue host to intercept traffic and capture credentials.

#### Remediation

Configure every listed DNS zone to accept **Secure only** dynamic updates in DNS Manager (`dnsmgmt.msc` > Zone Properties > General > Dynamic updates) or via `dnscmd`:

```cmd
dnscmd <servername> /Config <zone> /AllowUpdate 2
```

Because the setting is stored in Active Directory, updating it once replicates to all DNS servers loading the zone.

#### Scope and notes

- **Severity mapping:** Maester reports overall severity **Critical**; per-finding severities are **Critical (ANSSI 1)** for the domain zone or any `_msdcs` zone, and **Medium (ANSSI 3)** for any other AD-integrated primary zone.
- **Evaluated partitions & objects:** Searches `dnsZone` objects (plus one-level `(objectClass=*)` under `MicrosoftDNS` containers) in `CN=System`, `DomainDnsZones`, `ForestDnsZones`, and enabled custom application partitions held by the target DC (excluding other domains' `DomainDnsZones`). Decodes `dNSProperty` (`MS-DNSP` 2.3.2.1) and evaluates primary zones only (excluding stub, secondary, and conditional forwarder zones, `RootDNSServers`, `CNF:` conflict objects—inferred not loaded by DNS—and `..` objects). Custom-partition rows display the partition DN.
- **Not checked:** Other DNS zone properties, file-backed zones, zone/record ACLs, zones inside containers that hide their `name`, other domains' `DomainDnsZones`, and custom application partitions not held by the target DC.
- **Fail-closed behavior:** Uses the pack's read-only LDAP fallback; skips if RootDSE/`CN=Partitions`/required partitions cannot be read, if a `CN=Partitions` object lacks `nCName` or `objectClass` (a DNS-bearing partition may have been missed), if no zones are found (or only excluded objects), if a zone lacks type/update properties (names up to 10), or if hidden-class objects or List Object mode prevent a clean pass (unless a nonsecure zone is found). Custom application partitions not held by the target DC are named in the result and do not prevent a verdict, so a pass can occur even if a zone in an unheld custom partition accepts nonsecure updates. See [Methodology](../METHODOLOGY.md) for LDAP fallback, credential caveat, and List Object mode details.

#### References

- [ANSSI Active Directory checkpoints: Misconfigured DNS zones](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_dnszone_bad_prop)
- [Microsoft Learn: MS-DNSP dnsProperty](https://learn.microsoft.com/openspecs/windows_protocols/ms-dnsp/445c7843-e4a1-4222-8c0f-630c230a4c80)
- [Microsoft Learn: DNS zones are CNF or conflict mangled in Active Directory](https://learn.microsoft.com/troubleshoot/windows-server/networking/dns-records-not-present)

<!--- Results --->

%TestResult%