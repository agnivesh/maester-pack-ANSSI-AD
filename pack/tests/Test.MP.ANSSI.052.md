This test checks that no privileged account has its password secrets cached on a read-only domain controller (RODC).

#### Why this matters

RODCs are often deployed in less physically secure locations and cache only the credentials permitted by their Password Replication Policy. If a privileged account's secrets are revealed to an RODC, an attacker who compromises that RODC can extract those credentials and escalate to domain-wide control.

#### Remediation

1. Ensure each RODC's Password Replication Policy Denied list (`msDS-NeverRevealGroup`, checked by ANSSI-AD-065) includes `Administrators` (`S-1-5-32-544`), `Domain Admins` (RID `512`), `Account Operators` (`S-1-5-32-548`), `Server Operators` (`S-1-5-32-549`), `Backup Operators` (`S-1-5-32-551`), and `Denied RODC Password Replication Group` (RID `572`).
2. Reset the password of every privileged account listed in the result, as its secrets have already been replicated to the RODC.

#### Scope and notes

- **Evaluated scope:** Reads `msDS-RevealedList` (in ranges) on RODCs of the collected domain via LDAP fallback (ignores `Connect-Maester` credentials; see [Methodology](../METHODOLOGY.md)) and fails if any privileged user or computer account (enabled or disabled) appears in the list. Active Directory removes an entry from `msDS-RevealedList` once the account's password changes.
- **Privileged account & child-domain limits:** Resolves privileged accounts using the ANSSI default privileged groups ([Methodology](../METHODOLOGY.md)) plus `member` / `memberOf` and `primaryGroupID` searches. In a child domain, forest-root `Enterprise Admins` members are not known locally—run the pack against the forest root domain too (accounts in the child domain privileged only through root `Enterprise Admins` are flagged as unfollowed on the root run). In the forest root, child-domain members of privileged groups cannot be followed and make the list incomplete.
- **Access & evaluation caveats:** If `Administrators` or `Domain Admins` has no readable `member` and no `memberOf` matches, the list is incomplete; `Schema Admins` and `Enterprise Admins` (when empty) and nested empty groups are treated as empty (nested groups that are `primaryGroupID` targets are noted separately). When both `member` and `memberOf` hide the members of another privileged group (such as `Account Operators`), the test treats the group as empty rather than indeterminate and can miss a privileged account cached on an RODC and pass (unlike ACL checks in [Methodology](../METHODOLOGY.md)). An account privileged solely via `primaryGroupID` that hides both its class and `primaryGroupID`, or objects in containers without List Contents, cannot be detected.
- **Skip / not-pass conditions:** Passes as having no RODCs only when neither Maester nor the pack's search finds one (and no unlinked/unreadable DC entry might be an RODC). Skips if computers/DC entries/users/groups are missing, `Administrators` or `Domain Admins` is missing, searches fail, or privileged-list completeness fails when no finding is otherwise reported. Unreadable `msDS-RevealedList` on an RODC prevents passing (skips if no other finding; fails with count otherwise). Does not pass when List Object mode is enabled (`dSHeuristics` 3rd char = `1`) or Maester did not return the Configuration partition; an empty or unreadable `dSHeuristics` value only adds a note and can still pass (see [Methodology](../METHODOLOGY.md)).

#### References

- [ANSSI Active Directory checkpoints: Privileged users revealed on RODC](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_rodc_priv_revealed)
- [Microsoft Learn: MS-ADTS, msDS-RevealedList](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/4ffbc8e2-4701-492b-a63b-29f76ec62b15)
- [Microsoft Learn: Get-ADDomainControllerPasswordReplicationPolicyUsage](https://learn.microsoft.com/powershell/module/activedirectory/get-addomaincontrollerpasswordreplicationpolicyusage)

<!--- Results --->

%TestResult%
