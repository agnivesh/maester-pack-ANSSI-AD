Audits the `DnsAdmins` group for non-privileged members (direct, nested, or via `primaryGroupID`) and verifies that only privileged principals own or hold dangerous permissions on the group.

#### Why this matters

The DNS Server service typically runs on domain controllers as `NT AUTHORITY\SYSTEM`, and members of `DnsAdmins` control all domain DNS zones. A member can configure the `ServerLevelPluginDll` setting to make the DNS service load an arbitrary DLL on a domain controller, achieving code execution as the domain controller. Microsoft introduced a registry restriction for this behavior (CVE-2021-40469), but that restriction can be lifted and cannot be verified from Active Directory, so ANSSI treats `DnsAdmins` as privileged and recommends keeping it empty.

#### Remediation

Empty `DnsAdmins` and delegate DNS administration without it (see `MP.ANSSI.029`). Then harden the group object itself:

- Set **Domain Admins** as the owner of `DnsAdmins`.
- Add a **Deny** ACE for **Everyone** covering changing the owner, modifying permissions, and modifying group membership.

#### Scope and notes

- **Group lookup:** Finds `DnsAdmins` by `sAMAccountName` (it has no fixed RID); falls back to a name-only search if its `objectClass` is hidden. If `DnsAdmins` is not found, the check passes only when `CN=MicrosoftDNS,CN=System` is also absent; otherwise it skips.
- **Expected principals:** Includes ANSSI privileged groups, Windows default `Group` ACE principals (`Local System`, `Enterprise Domain Controllers`, `Principal Self`, `Administrators`, `Domain Admins`, `Domain Controllers`, `Key Admins`, `Enterprise Key Admins`), and forest-root equivalents.
- **Severity and ACE evaluation:** Every non-privileged member, non-privileged owner, or dangerous right is reported as **Critical** (ANSSI level 1). Child-object-only ACEs and rights negated by an earlier Deny ACE (for the same principal, `Everyone`, or `Authenticated Users`) are excluded; conditional ACEs are evaluated as if met (conditional denies do not negate).
- **Incomplete data and fail-closed behavior:** Empty `DnsAdmins` is accepted as the default (with a note that hidden members look identical). Indeterminate principals (unreadable `primaryGroupID` or incomplete privileged-group resolution) are listed separately (up to 20) and cause a skip rather than a pass—except broad groups (`Everyone`, `Authenticated Users`, `Anonymous Logon`, `Users`, `Guests`, `Pre-Windows 2000 Compatible Access`, `Domain Users`, `Domain Computers`), which always fail.
- **Out of scope:** Does not audit `DnsAdmins` permissions on the DNS container (`MP.ANSSI.029`) or DNS server configuration.
- **Shared collection mechanics:** Uses read-only LDAP fallback (without `Connect-Maester` credentials), dynamic privileged-group resolution, cross-domain/child-domain handling, List Object mode checks, and Exchange shared-permissions notes as described in [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Dangerous permissions on the DnsAdmins group](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_dnsadmins)
- [Microsoft Learn: Active Directory security groups — DnsAdmins](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-groups#default-security-groups)
- [Microsoft Learn: Dnscmd /config /serverlevelplugindll](https://learn.microsoft.com/windows-server/administration/windows-commands/dnscmd#dnscmd--config-command)
- [Microsoft MSRC: CVE-2021-40469 — Windows DNS Server Remote Code Execution Vulnerability](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-40469)
- [Microsoft Learn: Group class default security descriptor](https://learn.microsoft.com/windows/win32/adschema/c-group)
- [Microsoft Learn: Split permissions in Exchange Server](https://learn.microsoft.com/exchange/permissions/split-permissions/split-permissions)

<!--- Results --->

%TestResult%
