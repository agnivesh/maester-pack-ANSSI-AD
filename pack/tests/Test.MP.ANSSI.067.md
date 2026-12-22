This test checks that the `Allowed RODC Password Replication Group` has no members.

#### Why this matters

By default, every RODC includes `Allowed RODC Password Replication Group` (RID `571`) in its `msDS-RevealOnDemandGroup` list, and the group is created empty. Any account or nested group added to it can have its password cached on every RODC in the domain—including RODCs in unrelated or less secure sites—widening the blast radius if any single RODC is compromised.

#### Remediation

1. Remove all members from `Allowed RODC Password Replication Group`.
2. For each RODC that needs to cache passwords, create a dedicated group containing only the users and computers for that site and add it to that RODC's policy (`Add-ADDomainControllerPasswordReplicationPolicy -AllowedList`).
3. Audit accounts whose passwords are already cached on RODCs and reset any that should not have been replicated.

#### Scope and notes

- **Evaluated scope:** Locates the group by SID (`<domain SID>-571`) and reads both `member` (in ranges) and `(memberOf=<group DN>)` via LDAP fallback (ignores `Connect-Maester` credentials; see [Methodology](../METHODOLOGY.md)). Fails if at least one direct member exists (including nested groups), whether or not its SID is readable. Does not check which passwords are already cached (see ANSSI-AD-052). Result rows are prefixed with the domain from the object's DN.
- **Read-access verification & limit:** Because an empty `member` list can mean either an empty group or denied `Membership` read access, when RID `571` appears empty the test checks the built-in `Users` group (`S-1-5-32-545`) as a read-access probe. If `Users` is missing, appears empty, or has `memberOf` members omitted from `member`, the test skips. **Limit:** A read restriction placed specifically on `Allowed RODC Password Replication Group` (or inherited from `CN=Users`) without affecting `CN=Builtin\Users` goes unnoticed and passes. If only `member` is hidden on RID `571`, domain-local members are still caught via `memberOf` (failing with a note), while cross-domain members would be missed.
- **Skip / not-pass conditions:** Skips if the domain/SID is missing, an LDAP search fails, or the group is not found.

#### References

- [ANSSI Active Directory checkpoints: Dangerous configuration of replication groups for RODCs (allow)](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_rodc_allowed_group)
- [Microsoft Learn: Active Directory security groups, Allowed RODC Password Replication Group](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-groups#allowed-rodc-password-replication)
- [Microsoft Learn: Add-ADDomainControllerPasswordReplicationPolicy](https://learn.microsoft.com/powershell/module/activedirectory/add-addomaincontrollerpasswordreplicationpolicy)

<!--- Results --->

%TestResult%
