Audits all users, computers, and groups (enabled or disabled) in the domain to ensure none have `sIDHistory` populated.

#### Why this matters

`sIDHistory` is intended for temporary access continuity during domain migrations. Leaving `sIDHistory` populated afterward weakens Kerberos trust boundaries, complicates security monitoring (successful additions generate event `4765`, and failed attempts generate event `4766`), and can be abused to grant unauthorized resource access.

#### Remediation

Once migrations are complete, verify that no resource ACLs still rely on the legacy SID (re-applying permissions to the new identity where needed), then clear `sIDHistory` on all affected objects:

```powershell
Get-ADUser -Identity <account> -Properties SIDHistory | Select-Object -ExpandProperty SIDHistory
Set-ADUser -Identity <account> -Remove @{SIDHistory='S-1-5-21-...'}
```

#### Scope and notes

- **Overlap:** Findings reported by `MP.ANSSI.053` also fail `MP.ANSSI.070` (at lower severity here); privileged SIDs with RID `>= 1000` from other domains or forests are flagged here without failing `MP.ANSSI.053`.
- **Fail-closed behavior:** Evaluates objects in the collected domain only; skips if `Users`, `Computers`, or `Groups` was not returned, if no objects were collected across all three categories, or if any object's `sIDHistory` was not returned (unless another object has a non-empty `sIDHistory`). Blank values are ignored.
- **Shared collection mechanics:** Uses List Object mode checks as described in [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Accounts or groups with SID history set](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_sidhistory_present)
- [Microsoft Learn: Unsecure SID History attributes](https://learn.microsoft.com/defender-for-identity/security-posture-assessments/accounts#unsecure-sid-history-attributes)
- [Microsoft Learn: Appendix L — Events to monitor](https://learn.microsoft.com/windows-server/identity/ad-ds/plan/appendix-l--events-to-monitor)
- [Microsoft Learn: Using DsAddSidHistory](https://learn.microsoft.com/windows/win32/ad/using-dsaddsidhistory)

<!--- Results --->

%TestResult%
