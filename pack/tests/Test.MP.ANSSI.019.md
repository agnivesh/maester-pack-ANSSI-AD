This test checks that every writable and read-only domain controller has rotated its computer account password within the last 45 days.

#### Why this matters

Domain controllers automatically rotate their machine account password every 30 days by default. A domain controller whose password has not changed in over 45 days has stale secrets, may be out of sync with Active Directory replication, or may have had password rotation disabled—which can indicate misconfiguration or compromise.

#### Remediation

1. Verify on the affected domain controller that `HKLM\System\CurrentControlSet\Services\Netlogon\Parameters\DisablePasswordChange` is `0` or absent and `MaximumPasswordAge` is `30` (and not overridden by GPO).
2. Confirm the `NETLOGON` service is running (`sc.exe query netlogon`).
3. Verify the secure channel and password synchronization (`nltest /SC_VERIFY:<DomainName>`, where `<DomainName>` is the NetBIOS name of the domain), which should return `0 0x0 NERR_Success`.

#### Scope and notes

- **Severity:** Critical (ANSSI level 1).
- **Evaluated scope:** Evaluates DCs of the collected domain (identified by primary group `516`/`521` or Configuration partition DC entries) and fails when `pwdLastSet` is older than 45 whole days or unset. Disabled DC accounts are still checked (the table reports enabled status or `Unknown` if `userAccountControl` was unreadable).
- **Entra Kerberos exclusion:** Excludes Microsoft Entra Kerberos (`AzureADKerberos`) candidates when their SID matches the documented SCP (`CN=900274c4-b7d2-43c8-90ee-00a9f650e335,CN=AzureAD,CN=System`), as its key is rotated via `Set-AzureADKerberosServer`. Applies only when at least one detected controller is not a candidate (if all detected controllers are candidates, none are excluded); unmatched/unreadable cases follow the same fallback as ANSSI-AD-006.
- **Skip / not-pass conditions:** Skips if computers or DC entries are missing or no DC is found. Does not pass when List Object mode (`dSHeuristics` 3rd char = `1`) is enabled or the Configuration partition is not returned; an absent or unreadable `dSHeuristics` value only adds a note and can still pass (see [Methodology](../METHODOLOGY.md)). Result rows are prefixed with the domain from the object's DN.

#### References

- [ANSSI Active Directory checkpoints: Domain controllers with passwords unchanged for more than 45 days](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_password_change_dc_no_change)
- [Microsoft Learn: Domain member, maximum machine account password age](https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/domain-member-maximum-machine-account-password-age)

<!--- Results --->

%TestResult%
