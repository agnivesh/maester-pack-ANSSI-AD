This test checks that every enabled server has changed the password of its computer account within the last 45 days.

By default, servers change their password automatically every 30 days. When the change does not happen, the secret of the server is not renewed. The reason must be investigated as it may be indicative of a compromise.

#### Remediation action

First, check the following registry values on the server:

- `HKLM\System\CurrentControlSet\Services\Netlogon\Parameters\DisablePasswordChange` must be set to 0 or not exist.
- `HKLM\System\CurrentControlSet\Services\Netlogon\Parameters\MaximumPasswordAge` must be set to 30.

Reset incorrect values to their default setting, and check that no Group Policy Object overrides them.

If these values are correct, check that the `NETLOGON` service is started, for example with `sc.exe query netlogon`.

Finally, validate that the password of the machine and that of its account in the Active Directory database are synchronized. Run `nltest /SC_VERIFY:<DomainName>`, where `DomainName` is the NetBIOS name of the domain. Both verifications should display `0 0x0 NERR_Success`.

#### How the test works

The test treats a computer account as a server when its `operatingSystem` attribute contains `Server`. It leaves out the domain controllers, which ANSSI-AD-019 checks, and the cluster accounts, the accounts with a service principal name that starts with `MSClusterVirtualServer/`, which ANSSI-AD-047 checks. It ignores the disabled accounts. It fails when the `pwdLastSet` attribute of an enabled server is more than 45 days old, or when the password was never set.

The default change every 30 days leaves 15 days of margin before the test fails. A server that is switched off or no longer authenticates also fails this test; ANSSI-AD-059 reports those servers separately. A server whose password is older than 90 days also fails ANSSI-AD-046.

The test is skipped when the computers or the domain controller entries could not be read, or when
no enabled server computer account is in the collected data.

A server whose `userAccountControl` was not returned has no enabled state, so it cannot be
assessed, and it is never counted as disabled. When another server is reported, the test fails and
gives the number of servers it could not assess and the names of at most ten; otherwise it is
skipped and gives the same.

A computer account without an `operatingSystem` value may be a server whose value the identity that
runs Maester cannot read, or a device that never fills the attribute, such as an appliance. The test
cannot tell them apart. Managed service accounts have no `operatingSystem` either; the group managed
ones that Maester returned are left out, and when any computer without an `operatingSystem` would
be listed, the test runs one LDAP search to leave out standalone and delegated managed service
accounts it can see (ANSSI-AD-048 explains what the search may miss). If that search fails, they stay in the table and the
result says so. When such a computer is not known to be disabled, is neither a domain
controller nor a cluster account, and its password is more than 45 days old or was never set, the
result gives the number of these computers and lists all of them in a table of their own, with the
date and the enabled state, so that you can check them by hand. The list is not shortened, because
whoever may create computer accounts could otherwise push a real server out of it. Beyond 10,000
rows, the table says how many it shows. They do not prevent a pass: a server that hides its
operating system is listed there, not reported as a finding. The test is skipped for them only when
no domain controller shows an `operatingSystem` either, because the identity then probably cannot
read the attribute and no server can be recognized. When a server is reported, the test fails in
every case.

Each row of the result table starts with the domain that holds the object, read from its distinguished name. A row without one shows the domain that was scanned.

In List Object mode (third character of `dSHeuristics` is 1, which is not the default), a server can be hidden from the search without a trace. When the mode is on, or Maester did not return the configuration, so that the mode is unknown, the test does not pass: it is skipped with that reason when it finds nothing wrong. When it finds something, it fails and says so in the result. When `dSHeuristics` returned no value, as by default, the test can still pass, and the result says that the mode could be on.

#### Related links

- [ANSSI Active Directory checkpoints: Servers with passwords unchanged for more than 45 days](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_password_change_server_no_change_45)
- [Microsoft: Domain member, maximum machine account password age](https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/domain-member-maximum-machine-account-password-age)

<!--- Results --->

%TestResult%
