This test checks that the reveal list (`msDS-RevealOnDemandGroup`) of every read-only domain controller (RODC) contains no built-in account or group (RID < 1000) other than the Allowed RODC Password Replication Group.

#### Why this matters

`msDS-RevealOnDemandGroup` specifies which accounts and groups may have their passwords cached on an RODC. Accounts and groups with a RID below 1000 (such as `Administrator` `500`, `Domain Admins` `512`, or `Administrators` `544`) are built-in Windows principals and are mostly privileged; permitting them on an RODC exposes high-value credentials if the RODC is compromised.

#### Remediation

1. Remove the reported entries from the Allowed list on the Password Replication Policy tab of each RODC, or run:

```powershell
Remove-ADDomainControllerPasswordReplicationPolicy -Identity <RODC> -AllowedList '<entry>'
```

2. Allow only site-specific accounts via a dedicated custom group.
3. Audit cached credentials (`Get-ADDomainControllerPasswordReplicationPolicyUsage -Identity <RODC> -RevealedAccounts`) and reset the passwords of any privileged accounts already cached.

#### Scope and notes

- **Evaluated scope:** Reads `msDS-RevealOnDemandGroup` via LDAP fallback (ignores `Connect-Maester` credentials; see [Methodology](../METHODOLOGY.md)) on RODCs of the collected domain, resolving entries to SIDs (foreign security principals carry their SID in their name). Permits `Allowed RODC Password Replication Group` (RID `571`), which is empty by default and audited by ANSSI-AD-067.
- **Entra Kerberos scope:** Unlike DC health checks, the Microsoft Entra Kerberos server object (`AzureADKerberos`) is kept in scope because its reveal list matters.
- **Sibling boundaries:** Checks direct entries only (privileged accounts nested in a custom allowed group are not flagged here; cached privileged secrets are reported by ANSSI-AD-052).
- **Skip / not-pass conditions:** Passes as having no RODCs only when neither Maester nor the pack's search finds one and no unlinked/unreadable DC entry might be an RODC. An RODC with an empty `msDS-RevealOnDemandGroup` is never counted as compliant (cannot distinguish intentional removal of RID `571` from unreadable attribute). Skips if required Maester collections are missing, no DC is found, the search fails, or unassessed RODCs/unresolved entries exist without another finding (fails with counts if another finding exists). Does not pass when List Object mode is enabled (`dSHeuristics` 3rd char = `1`) or Maester did not return the Configuration partition; an absent `dSHeuristics` value (the default) can still pass with a note (see [Methodology](../METHODOLOGY.md)).

#### References

- [ANSSI Active Directory checkpoints: Dangerous configuration of read-only domain controllers (RODC) (reveal)](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_rodc_reveal)
- [Microsoft Learn: ms-DS-Reveal-OnDemand-Group attribute](https://learn.microsoft.com/windows/win32/adschema/a-msds-revealondemandgroup)
- [Microsoft Learn: Remove-ADDomainControllerPasswordReplicationPolicy](https://learn.microsoft.com/powershell/module/activedirectory/remove-addomaincontrollerpasswordreplicationpolicy)

<!--- Results --->

%TestResult%
