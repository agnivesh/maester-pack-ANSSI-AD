This test checks that only privileged principals (and an empty `DnsAdmins` group) own or hold dangerous permissions on `CN=MicrosoftDNS,CN=System` in the domain.

#### Why this matters

The Windows DNS service uses the ACL on `CN=MicrosoftDNS,CN=System` to determine who can manage DNS server configuration. Because the DNS service typically runs as `SYSTEM` on domain controllers, principals with write access here—most notably `DnsAdmins` by default—can load arbitrary DLLs (`ServerLevelPluginDll`) or abuse DNS server privileges to execute code on domain controllers and compromise the domain.

#### Remediation

1. Remove unexpected entries from `CN=MicrosoftDNS,CN=System,<domain>` using **ADSI Edit**, `ldp.exe`, or `dsacls`.
2. Empty the `DnsAdmins` group (see `MP.ANSSI.013`).
3. To delegate DNS zone administration without `DnsAdmins`, grant the delegated group **Read-only** permissions (`List Contents`, `Read All Properties`, `Read Permissions`, `List Object`) on `CN=MicrosoftDNS,CN=System`, and grant zone management permissions with inheritance inside `DC=DomainDnsZones`.

#### Scope and notes

- **Severity:** **Critical** (ANSSI level 1 only). All confirmed findings are reported as Critical.
- **Evaluation details:** `DnsAdmins` holds rights on `CN=MicrosoftDNS,CN=System` by default; `DnsAdmins`'s own permissions are suppressed when `DnsAdmins` is empty or has only confirmed privileged members (with complete membership), fail the check when `DnsAdmins` has at least one confirmed non-privileged member (direct, nested, or via `primaryGroupID`), and are retained as uncertain—causing a skip when no confirmed finding exists—if `DnsAdmins`'s SID or membership is unreadable or a member's privilege cannot be resolved. Dangerous rights held by any other non-privileged principal still fail the check even when `DnsAdmins` is empty. If Maester did not collect `DnsAdmins`, the pack searches by `sAMAccountName` alone so a hidden `objectClass` cannot conceal it. Child-only ACEs and `CreateChild` limited to user, computer, group, contact, or OU objects (such as Exchange's `Exchange Windows Permissions` grant) are ignored because the DNS service does not read those classes here.
- **Not checked:** `MicrosoftDNS` containers inside `DomainDnsZones` or `ForestDnsZones`, DNS server configuration settings such as `ServerLevelPluginDll` or patch levels, and accounts privileged only through another domain's group (outside forest-root admin groups). Callback/conditional allow ACEs are read as always matching, and conditional `Deny` ACEs never remove a right (so results can over-report).
- **Skipped / not-pass conditions:** Skips if `CN=MicrosoftDNS,CN=System` is missing (hidden or no Microsoft DNS server on a DC), if `DnsAdmins` has an uncollected/cross-domain member, if `DnsAdmins` holds rights while List Object mode is enabled or unreadable, or if `DnsAdmins` SID/class/ACL cannot be read. An empty `DnsAdmins` member list cannot be distinguished from an unreadable `member` attribute and is noted in the result.
- **Shared mechanics:** Privileged principal resolution, List Object mode, read-only LDAP fallback, and Exchange group notes are documented in [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Dangerous ACLs expose MicrosoftDNS server objects](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_permissions_msdns)
- [Microsoft: Active Directory security groups, DnsAdmins](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-groups#dnsadmins)
- [Microsoft: MS-ADTS, Checking Object Visibility](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/4a7705f7-c61e-4020-86a7-41a44fb233e5)
- [Microsoft: Split permissions in Exchange Server](https://learn.microsoft.com/exchange/permissions/split-permissions/split-permissions)

<!--- Results --->

%TestResult%
