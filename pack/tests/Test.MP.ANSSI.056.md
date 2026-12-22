Audits the built-in `Pre-Windows 2000 Compatible Access` group (`S-1-5-32-554`) to ensure it has no direct member other than `Authenticated Users` (`S-1-5-11`).

#### Why this matters

Members of `Pre-Windows 2000 Compatible Access` receive broad read permissions in Active Directory (including `tokenGroupsGlobalAndUniversal`) and access to legacy RPC enumeration on domain controllers. Adding `Everyone` or unnecessary accounts widens directory information disclosure, and `Everyone` can include anonymous users if `EveryoneIncludesAnonymous` is enabled.

#### Remediation

Verify that no Windows NT 4.0 systems or legacy applications require compatibility access, then remove all members other than `Authenticated Users` (`S-1-5-11`):

```powershell
net localgroup "Pre-Windows 2000 Compatible Access" <member> /delete
```

Note that installing Active Directory Certificate Services (AD CS) adds the CA server's computer account to this group; ANSSI notes that this membership is unnecessary in most cases and can be removed.

#### Scope and notes

- **Direct members only:** Evaluates direct members by `objectSid` (`S-1-5-11`); nested groups are not expanded. Cross-domain members are reported because `Authenticated Users` is always a local foreign security principal in the group's domain.
- **Overlap:** `Anonymous Logon` (`S-1-5-7`) fails both this check and the higher-severity `MP.ANSSI.039`.
- **Fail-closed and empty-group verification:** An empty group passes once the check confirms `Membership` readability against the built-in `Users` group (`S-1-5-32-545`); a read restriction on `Pre-Windows 2000 Compatible Access` alone (and not `Users`) would still appear empty. Skips if the group is missing, a search fails, or in-domain members lack readable SIDs or are missing from `member` (unless another non-`S-1-5-11` member is found).
- **Shared collection mechanics:** Uses read-only LDAP fallback (without `Connect-Maester` credentials) as described in [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Use of the "Pre-Windows 2000 Compatible Access" group](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_compatible_2000_not_default)
- [Microsoft Learn: Active Directory security groups — Pre-Windows 2000 Compatible Access](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-groups#default-security-groups)
- [Microsoft Learn: Some applications and APIs require access to authorization information on account objects](https://learn.microsoft.com/troubleshoot/windows-server/active-directory/apps-apis-require-access)
- [Microsoft Learn: Requirements for Network Management Functions on Active Directory Domain Controllers](https://learn.microsoft.com/windows/win32/netmgmt/requirements-for-network-management-functions-on-active-directory-domain-controllers)

<!--- Results --->

%TestResult%
