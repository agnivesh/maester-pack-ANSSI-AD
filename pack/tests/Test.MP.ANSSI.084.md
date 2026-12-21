This test checks that no Active Directory object has a `whenCreated` or `whenChanged` timestamp later than the target domain controller's current time (plus Kerberos clock skew tolerance).

#### Why this matters

`whenCreated` and `whenChanged` are set by the domain controller when an operation occurs, so future timestamps indicate either a misconfigured system clock (which can break Kerberos authentication beyond the 5-minute skew tolerance) or deliberate timestomping by an attacker to obscure when backdoor accounts, delegations, or permissions were modified.

#### Remediation

Verify time synchronization across all domain controllers and the NTP hierarchy (`w32tm /monitor`), then investigate any listed objects using `repadmin /showobjmeta` and Security event logs to rule out unauthorized modifications.

#### Scope and notes

- **ANSSI classification:** Warning, Maester severity **Medium**.
- **Evaluated partitions & threshold:** Queries the domain, Configuration, and Schema partitions on the target DC for objects where `whenCreated` or `whenChanged` exceeds the DC's RootDSE `currentTime` plus 5 minutes (and search duration). Application partitions (`DomainDnsZones`, `ForestDnsZones`) and other domains are not read.
- **Replication & clock caveat:** `whenCreated` is replicated, whereas `whenChanged` is per-DC (non-replicated), so results reflect the responding DC only. If the responding DC's own clock is skewed, comparisons will be skewed accordingly.
- **Lab baseline & fail-closed behavior:** A default Windows Server 2022 or 2025 domain with synchronized clocks should pass (inferred from defaults, not yet confirmed in a lab). Skips if RootDSE/`currentTime` cannot be read, or if a partition, date, or List Object mode prevents a clean pass (unless a future-dated object is found). See [Methodology](../METHODOLOGY.md) for LDAP fallback, credential caveat, and List Object mode details.

#### References

- [ANSSI Active Directory checkpoints: AD objects created or modified in the future](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#warning_misc_metadata_date)
- [Microsoft Learn: Windows Time service, how it works](https://learn.microsoft.com/windows-server/networking/windows-time-service/how-the-windows-time-service-works)

<!--- Results --->

%TestResult%