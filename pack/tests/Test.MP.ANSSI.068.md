This test checks that the `Denied RODC Password Replication Group` contains all required default privileged accounts and groups.

#### Why this matters

Every RODC includes `Denied RODC Password Replication Group` (RID `572`) in its never-reveal list so that high-privilege secrets never leave writable domain controllers. Removing any default member from this group can allow RODCs to cache that principal's credentials, exposing domain-level secrets if an RODC is compromised.

#### Remediation

1. Restore any missing direct members to `Denied RODC Password Replication Group`:
   - `Domain Controllers` (`<domain SID>-516`)
   - `Read-only Domain Controllers` (`<domain SID>-521`)
   - `Group Policy Creator Owners` (`<domain SID>-520`)
   - `Domain Admins` (`<domain SID>-512`)
   - `Cert Publishers` (`<domain SID>-517`)
   - `Enterprise Admins` (`<forest root SID>-519`)
   - `Schema Admins` (`<forest root SID>-518`)
   - `krbtgt` (`<domain SID>-502`)
2. Audit accounts already cached on RODCs and reset the password of any privileged account found.

#### Scope and notes

- **Evaluated scope:** Locates the group by SID (`<domain SID>-572`) and reads both `member` (in ranges) and `(memberOf=<group DN>)` via LDAP fallback (ignores `Connect-Maester` credentials; see [Methodology](../METHODOLOGY.md)). Matches required members strictly by SID (a same-named group from another domain or a member present only via nesting fails). Additional members are permitted.
- **Child-domain & forest-root resolution:** In non-root domains, `Schema Admins` and `Enterprise Admins` are checked using the forest-root SID (from trust or Configuration cross-reference `nCName`), reading `member` with the extended-DN LDAP control (`1.2.840.113556.1.4.529`) to obtain cross-domain SIDs.
- **Read-access verification & limit:** When RID `572` appears empty, the test probes `CN=Builtin\Users` (`S-1-5-32-545`) as in ANSSI-AD-067; if readable, an empty RID `572` fails with all required members missing (same `CN=Users`-specific read-restriction limit applies). If a required member is hidden in both `member` and `memberOf` with no other sign of incompleteness, it is reported missing (never passes).
- **Skip conditions:** Skips if the domain/SID/RootDSE is missing, a search fails, the group is missing, `Users` (`S-1-5-32-545`) cannot be read or does not list its members when RID `572` appears empty, the forest-root SID is unknown and no domain-local member is missing, `memberOf` reveals members hidden from `member` while required members seem missing, or unreadable-SID members could account for all missing members.
- **Fail conditions:** Fails if a domain-local required member is definitely missing (even when the forest-root SID is unknown), if more members are missing than unreadable-SID members, or if RID `572` appears empty while `Users` (`S-1-5-32-545`) is readable and lists its members.

#### References

- [ANSSI Active Directory checkpoints: Dangerous configuration of replication groups for RODCs (denied)](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_rodc_denied_group)
- [Microsoft Learn: Active Directory security groups, Denied RODC Password Replication Group](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-groups#denied-rodc-password-replication)
- [Microsoft Learn: Review the removal of the default members from the Denied RODC Password Replication Group](https://learn.microsoft.com/services-hub/health/remediation-steps-ad/review-the-removal-of-default-members-from-the-denied-rodc-password-replication-group)

<!--- Results --->

%TestResult%
