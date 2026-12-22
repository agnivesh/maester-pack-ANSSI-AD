Audits the built-in `Pre-Windows 2000 Compatible Access` group (`S-1-5-32-554`) to ensure `Anonymous Logon` (`S-1-5-7`) is not a direct or nested member.

#### Why this matters

Including `Anonymous Logon` in `Pre-Windows 2000 Compatible Access` grants unauthenticated network callers read access to directory attributes and legacy RPC/NetWksta enumeration on domain controllers, allowing anonymous attackers to enumerate users, groups, and other domain information.

#### Remediation

Verify that no legacy Windows NT 4.0 systems or applications still rely on anonymous directory access, then remove `Anonymous Logon` from the domain group (run with `/domain` to target the domain, or omit `/domain` when running directly on a domain controller; ANSSI recommends keeping only `Authenticated Users`, `S-1-5-11`):

```powershell
net localgroup "Pre-Windows 2000 Compatible Access" "Anonymous Logon" /delete /domain
```

#### Scope and notes

- **Direct and nested evaluation:** Expands nested security-enabled groups recursively; distribution groups (identified by `groupType`) are not expanded because they cannot confer access privileges. Members are matched by `objectSid` (`S-1-5-7`), not display name.
- **Overlap:** Direct non-`Authenticated Users` members (such as `Everyone`) are audited by `MP.ANSSI.056`; because `MP.ANSSI.056` evaluates direct members only, nested non-`Authenticated Users` members remain outside its scope.
- **Fail-closed and empty-group verification:** Cross-domain members cannot be `Anonymous Logon` (whose foreign security principal always resides in the group's domain) and do not block a verdict, but unreadable in-domain members, unreadable nested groups/`groupType`, or `memberOf`-only members not in `member` cause a skip unless `S-1-5-7` is already found. If the group appears empty, the check reads the built-in `Users` group (`S-1-5-32-545`) in `CN=Builtin` to confirm the scanning identity can read `Membership` attributes (a read restriction on `Pre-Windows 2000 Compatible Access` alone, and not `Users`, would still appear empty).
- **Shared collection mechanics:** Uses read-only LDAP fallback (without `Connect-Maester` credentials) as described in [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: The "Pre-Windows 2000 Compatible Access" group includes "Anonymous"](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_compatible_2000_anonymous)
- [Microsoft Learn: Active Directory security groups — Pre-Windows 2000 Compatible Access](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-groups#default-security-groups)
- [Microsoft Learn: Special identity groups — Anonymous Logon](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-special-identities-groups#default-special-identity-groups)
- [Microsoft Learn: Requirements for Network Management Functions on Active Directory Domain Controllers](https://learn.microsoft.com/windows/win32/netmgmt/requirements-for-network-management-functions-on-active-directory-domain-controllers)

<!--- Results --->

%TestResult%
