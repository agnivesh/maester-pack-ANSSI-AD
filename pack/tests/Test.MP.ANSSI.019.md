This test checks that every domain controller, writable or read-only, has changed the password of its computer account within the last 45 days.

By default, domain controllers change their password automatically every 30 days. When the change does not happen, the secret of the domain controller is not renewed, and the domain controller may be out of sync with the directory. The reason must be investigated as it may be indicative of a compromise.

#### What ANSSI says and how it rates the risk

ANSSI states that domain controllers change their password every 30 days by default, so one that has not changed it for more than 45 days has secrets that are not renewed, and the cause must be investigated because it may indicate a compromise.

ANSSI rates it level 1, and Maester rates it Critical to match: a domain controller that stops rotating its password may be compromised, so the cause is investigated with level 1 urgency.

#### Remediation action

First, check the following registry values on the domain controller:

- `HKLM\System\CurrentControlSet\Services\Netlogon\Parameters\DisablePasswordChange` must be set to 0 or not exist.
- `HKLM\System\CurrentControlSet\Services\Netlogon\Parameters\MaximumPasswordAge` must be set to 30.

Reset incorrect values to their default setting, and check that no Group Policy Object overrides them.

If these values are correct, check that the `NETLOGON` service is started, for example with `sc.exe query netlogon`.

Finally, validate that the password of the machine and that of its account in the Active Directory database are synchronized. Run `nltest /SC_VERIFY:<DomainName>`, where `DomainName` is the NetBIOS name of the domain. Both verifications should display `0 0x0 NERR_Success`.

#### How the test works

The test finds the computer accounts of the domain controllers: the accounts whose primary group is Domain Controllers or Read-only Domain Controllers, and the accounts that a domain controller entry of the configuration partition points to through its server reference. It fails when the `pwdLastSet` attribute of an account is more than 45 days old, or when the password was never set.

It checks disabled accounts too: ANSSI's checkpoint does not exclude them. The result table shows
whether each account is enabled, or `Unknown` when its enabled state was not read (its
`userAccountControl` could not be read); that state does not change the verdict.

The default change every 30 days leaves 15 days of margin before the test fails. Only the domain
controllers of the domain that was collected are evaluated. The age in days is the number of whole
days elapsed.

The test is skipped when the computer accounts or the domain controller entries of the configuration
partition were not returned by the domain controller, and when no domain controller computer account
is in the collected data.

Microsoft Entra Kerberos (cloud Kerberos trust) creates a computer account that looks like a
read-only domain controller with no server behind it and no entry in the sites. It has no automatic
machine password cycle; its key is rotated with `Set-AzureADKerberosServer` and is not checked by
this test. When such a candidate exists alongside other controllers, the pack reads the documented
service connection point (`CN=900274c4-b7d2-43c8-90ee-00a9f650e335,CN=AzureAD,CN=System`) and leaves
the account out only when its SID matches (never by name), naming it in the result. If the LDAP
search fails or the domain or candidate account SID cannot be read, the account is judged as a
domain controller and the result says so; if no usable matching connection point is found, it
remains in scope without a separate note.

Each row of the result table starts with the domain that holds the object, read from its distinguished name. A row without one shows the domain that was scanned.

In List Object mode (third character of `dSHeuristics` is 1, which is not the default), a domain controller can be hidden from the search without a trace. When the mode is on, or Maester did not return the configuration, so that the mode is unknown, the test does not pass: it is skipped with that reason when it finds nothing wrong. When it finds something, it fails and says so in the result. When `dSHeuristics` returned no value, as by default, the test can still pass, and the result says that the mode could be on.

#### Related links

- [ANSSI Active Directory checkpoints: Domain controllers with passwords unchanged for more than 45 days](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_password_change_dc_no_change)
- [Microsoft: Domain member, maximum machine account password age](https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/domain-member-maximum-machine-account-password-age)

<!--- Results --->

%TestResult%
