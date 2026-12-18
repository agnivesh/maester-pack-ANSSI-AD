This test checks that no account has constrained delegation to a service name that no account holds.

This check is not part of the ANSSI checklist. It was added because anyone who may write `servicePrincipalName` on any computer or service account, which needs no special privilege, can claim a service name that nobody holds and then receives the tickets that the delegation allows. Elad Shamir described this in February 2022 ("ghost SPN-jacking") and advises auditing constrained delegation that points to such names.

Constrained delegation lets an account ask for service tickets in the name of other users to the services listed in its `msDS-AllowedToDelegateTo` attribute. Each entry is a service principal name (SPN), such as `cifs/app1.contoso.com`. An entry stays after the server it named was renamed or removed, and the name is then free. Someone who can write the SPN of any account adds it there, and the delegating account can obtain a ticket for any user, including an administrator, to that account.

Severity is Medium: the weakness needs a delegating account that the attacker controls and the right to write an SPN, and it gives access to the one account that claims the name. Constrained delegation to a privileged service is judged by ANSSI-AD-008 and ANSSI-AD-010.

#### Remediation action

Remove the entry from `msDS-AllowedToDelegateTo` of the account if nothing uses it, or register the name again on the account of the service. Accounts of administrators that must never be delegated can be added to the Protected Users group.

#### How the test works

The pack reads every account with `msDS-AllowedToDelegateTo`, users and computers, enabled or not, and the table of service classes in the `sPNMappings` attribute of `CN=Directory Service`. For each target it asks in a few searches (25 names at a time, not one per account) which accounts hold the name, or its `HOST/` alias: the KDC treats `cifs/server` as `host/server`, so a target is held when an account holds that exact name, or `host/server` in the same form (the same port, instance name and trailing dot, or none), as every computer account has by default. An account that holds only another form leaves the target not assessed, see below. The aliases come from `sPNMappings`, never from a fixed list.

A target that no account holds is reported only when the answer can be told from this domain:

- the scanned domain is the only domain of its forest, read from the cross-references of the configuration partition. An SPN may belong to an account of any domain of the forest, and a search of one domain does not see the others (the pack does not search the global catalog). With several domains, a target that nobody holds here is not assessed, and a target that an account holds is fine;
- the host is a single label or is the DNS name of the domain or below it. Another host may belong to another forest, which cannot be searched.

Other cases are counted as not assessed, with the reason, in every result, and the first 10 are listed as account and target ("and N more" after that). A host that is an IP address (IPv4 or IPv6) is not assessed unless an account holds that exact name. A failing result lists the accounts and the names and says how many targets could not be assessed. Without a finding the test is skipped when one target could not be assessed, when a row came back without its targets, or when the `sPNMappings` attribute could not be read: the class of a target could then have an alias. The test passes when no account has constrained delegation or when an account holds every target.

A target with a port or an instance name (`MSSQLSvc/db1.contoso.com:1433`) counts as held only when an account holds that exact name, or the HOST name with the same port and instance (`HOST/db1.contoso.com:1433`) and the service class is in the alias list. When an account holds only `HOST/db1.contoso.com`, without the port or instance, the target is not assessed: Microsoft does not document whether the KDC accepts that, so the test does not pass on it. The same rule holds for the trailing dot after the host (`cifs/db1.contoso.com.`) in both directions: an account that holds only the name written the other way (with the dot for a target without, without the dot for a target with), or the HOST name written the other way, leaves the target not assessed, never a finding and never a pass. A value without a service class (`/db1.contoso.com`) is not assessed either. The service classes that are aliases themselves, such as HOST, come from the values of `sPNMappings`. Only the accounts of this domain are read: accounts of other domains that delegate are not, and the result says so. Disabled accounts are judged too, and the result shows whether each is enabled.

An account hidden from the identity that reads, or an SPN it cannot read (it is readable by authenticated users by default), looks like an absent name. In List Object mode (third character of `dSHeuristics` is 1), and when Maester did not return the configuration, the names that nobody holds are only candidates: the test lists them and is skipped. The search reads as the identity that runs Maester, over the domain controller and TLS mode of its connection, and the result names that identity.

A default Windows Server 2022 or 2025 domain has no constrained delegation, so the test passes. This is inferred and has not yet been confirmed in a lab.

Not checked: delegation to a service of another forest, resource-based constrained delegation (`msDS-AllowedToActOnBehalfOfOtherIdentity`), who may write SPNs, and whether the account that delegates is privileged.

#### Related links

- [Elad Shamir: SPN-jacking, an edge case in WriteSPN abuse](https://eladshamir.com/2022/02/10/SPN-jacking.html)
- [Microsoft: Service principal names](https://learn.microsoft.com/windows/win32/ad/service-principal-names)
- [Microsoft: SPN-Mappings attribute](https://learn.microsoft.com/windows/win32/adschema/a-spnmappings)
- [Microsoft: Service-Principal-Name attribute](https://learn.microsoft.com/windows/win32/adschema/a-serviceprincipalname)

<!--- Results --->

%TestResult%
