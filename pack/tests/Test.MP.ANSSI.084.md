This test checks that no Active Directory object has a creation or change date later than the current time of the domain controller.

ANSSI lists this as a warning, not as a vulnerability. The dates `whenCreated` and `whenChanged` are set by the domain controller at the time of the operation, so a date in the future cannot happen in normal operation. There are two usual causes:

- A clock that was wrong on a domain controller, or on a machine that wrote the object. This is the most common and most harmless cause, but Active Directory and Kerberos rely on a consistent time base (Kerberos tolerates 5 minutes of difference by default).
- A deliberate change of the timestamps (timestomping). An attacker with enough rights can edit these attributes to backdate or postdate the creation of accounts, backdoors or delegations.

During an investigation, a reliable timeline is essential. Wrong dates distort it and make it harder to match events with the other logs.

#### Remediation action

Check the time synchronization of every domain controller (NTP hierarchy and the `W32Time` service), for example with `w32tm /monitor`. Then investigate the objects in the result to rule out a malicious change: who changed them, from which domain controller, and when (the security event log and replication metadata with `repadmin /showobjmeta`).

#### How the test works

The test asks the domain controller of Maester's connection for its own time (`currentTime` of its root DSE), not the clock of the machine that runs Maester. It adds 5 minutes, the default Kerberos tolerance for clock skew, and asks the controller for the objects of the domain, configuration and schema partitions whose `whenCreated` or `whenChanged` is later than that limit. The filter runs on the domain controller, so a large domain is not read in full. The pack checks each returned date again, with the time that the searches took added to the limit, so that an object changed during a slow search is not reported. It reports an object only when a date it holds is after that limit. The result table shows which attribute is after the limit.

The pack reads as the identity that runs Maester, on the same domain controller and with the same TLS mode as Maester. The result names the controller, its time and the identity.

`whenChanged` is not replicated: each domain controller sets it when it applies a change, so another controller may hold other values for the same object. Only the values of the controller that answered were read, and the result says which one it was. `whenCreated` is replicated.

Not read: the application partitions (`DomainDnsZones`, `ForestDnsZones`) and the partitions of other domains. Run the pack against each domain.

If the clock of the domain controller that answers is itself wrong, the comparison is wrong with it: objects written by a controller with a faster clock may be reported, and objects written by a slow one are not. Fix the time synchronization first.

The test is skipped when the root DSE or its time cannot be read, or when it finds nothing but a partition could not be read, a date could not be read, or List Object mode (third character of `dSHeuristics`) may hide an object from the search. When an object is found, the test fails and also gives these doubts.

A default Windows Server 2022 or 2025 domain with synchronized clocks has no such object, so the test passes. This is inferred from the defaults and is not yet confirmed in a lab.

#### Related links

- [ANSSI Active Directory checklist: AD objects created or modified in the future](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#warning_misc_metadata_date)
- [Microsoft Learn: Windows Time service, how it works](https://learn.microsoft.com/windows-server/networking/windows-time-service/how-the-windows-time-service-works)
- [Microsoft Learn: Maximum tolerance for computer clock synchronization](https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/maximum-tolerance-for-computer-clock-synchronization)

<!--- Results --->

%TestResult%
