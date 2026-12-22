Audits users, computers, and groups (including disabled accounts) for `sIDHistory` values containing a well-known SID or the SID of a privileged domain account or group.

#### Why this matters

`sIDHistory` injects additional SIDs into a principal's access token. While legitimate domain migrations copy ordinary SIDs, a well-known SID (such as `S-1-5-32-544` Administrators or `S-1-5-18` SYSTEM) or a privileged domain SID (such as `Enterprise Admins` `-519` or `Domain Admins` `-512`) grants the holder those privileges—making it a classic stealthy persistence and privilege-escalation vector.

#### Remediation

Investigate how each unexpected SID was added, then remove it from `sIDHistory` (use `Get-ADComputer`/`Set-ADComputer` for computers or `Get-ADGroup`/`Set-ADGroup` for groups):

```powershell
Get-ADUser -Identity <account> -Properties SIDHistory | Select-Object -ExpandProperty SIDHistory
Set-ADUser -Identity <account> -Remove @{SIDHistory='S-1-5-21-...'}
```

#### Scope and notes

- **Flagged SID categories:** Reports (1) **Well-known SIDs** (not starting with `S-1-5-21`), (2) **Privileged domain SIDs** (`S-1-5-21-a-b-c-<rid>` with RID `< 1000`, such as `500`, `502`, `512`, `518`, `519`), and (3) **Privileged accounts or groups of this domain** (RID `>= 1000` resolved via the pack's privileged-access list, which is built only when any `sIDHistory` is present).
- **Overlap and cross-domain limit:** Ordinary migrated SIDs (RID `>= 1000` not in the domain's privileged list) are reported by `MP.ANSSI.070`. Privileged accounts or groups with RID `>= 1000` from *other* domains or forests are not recognized here (only RID `< 1000` is caught cross-domain).
- **Fail-closed behavior:** Skips if `Users`, `Computers`, or `Groups` fail to load, if all three collections are empty, or if any `sIDHistory` value is unreadable or unparseable (unless a confirmed finding is already present). If the privileged-group list is incomplete or fails to build, the check notes this, still evaluates well-known and RID `< 1000` SIDs, and can still pass without detecting privileged SIDs with RID `>= 1000` (so a pass does not represent complete coverage).
- **Shared collection mechanics:** Uses read-only LDAP fallback (without `Connect-Maester` credentials), dynamic privileged-group resolution, and List Object mode checks as described in [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Accounts or groups with unexpected SID history](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_sidhistory_dangerous)
- [Microsoft Learn: Security identifiers — well-known SIDs](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-identifiers#well-known-sids)
- [Microsoft Learn: Unsecure SID History attributes](https://learn.microsoft.com/defender-for-identity/security-posture-assessments/accounts#unsecure-sid-history-attributes)
- [Microsoft Learn: Using DsAddSidHistory](https://learn.microsoft.com/windows/win32/ad/using-dsaddsidhistory)

<!--- Results --->

%TestResult%
