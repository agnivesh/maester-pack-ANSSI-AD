This test checks that the never-reveal list (`msDS-NeverRevealGroup`) of every read-only domain controller (RODC) directly contains the required default privileged groups.

#### Why this matters

An RODC's `msDS-NeverRevealGroup` attribute defines accounts and groups whose passwords must never be cached on that RODC, overriding any Allow entries. If a privileged group is omitted from this list, its members' credentials could be replicated to and extracted from a compromised RODC in a branch or perimeter site.

#### Remediation

Add the missing groups to the Denied list on the Password Replication Policy tab of each reported RODC in Active Directory Users and Computers, or run:

```powershell
Add-ADDomainControllerPasswordReplicationPolicy -Identity <RODC> -DeniedList `
    'Administrators', 'Server Operators', 'Account Operators', 'Backup Operators', `
    'Denied RODC Password Replication Group'
```

#### Scope and notes

- **Required direct entries:** Checks for `Administrators` (`S-1-5-32-544`), `Server Operators` (`S-1-5-32-549`), `Account Operators` (`S-1-5-32-548`), `Backup Operators` (`S-1-5-32-551`), and `Denied RODC Password Replication Group` (domain RID `572`), matched by SID. A required group reached only via nesting is reported as missing.
- **Sibling boundaries:** Does not check the Allowed list (ANSSI-AD-066) or the members of `Denied RODC Password Replication Group` (ANSSI-AD-068). Evaluates only RODCs in the collected domain.
- **Access & evaluation caveats:** Reads `msDS-NeverRevealGroup` via LDAP fallback (ignores `Connect-Maester` credentials; see [Methodology](../METHODOLOGY.md)). An identity unable to read `msDS-NeverRevealGroup` sees an empty list and causes the RODC to fail.
- **Skip / not-pass conditions:** Passes as having no RODCs only when neither Maester nor the pack's search finds one and no unlinked/unreadable DC entry might be an RODC. Skips if required Maester collections are empty/missing, no DC is found, or the LDAP search fails (even if Maester returned no RODC). If an RODC was not returned by the search or a required group is missing from Maester's groups, skips when no gap is found and fails with counts when one is. Does not pass when List Object mode (`dSHeuristics` 3rd char = `1`) is enabled or the Configuration partition is not returned; an absent or unreadable `dSHeuristics` value only adds a note and can still pass (see [Methodology](../METHODOLOGY.md)).

#### References

- [ANSSI Active Directory checkpoints: Dangerous configuration of read-only domain controllers (RODC) (neverReveal)](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_rodc_never_reveal)
- [Microsoft Learn: ms-DS-Never-Reveal-Group attribute](https://learn.microsoft.com/windows/win32/adschema/a-msds-neverrevealgroup)
- [Microsoft Learn: Add-ADDomainControllerPasswordReplicationPolicy](https://learn.microsoft.com/powershell/module/activedirectory/add-addomaincontrollerpasswordreplicationpolicy)
- [Microsoft Learn: Well-known SIDs](https://learn.microsoft.com/windows/win32/secauthz/well-known-sids)

<!--- Results --->

%TestResult%
