This test checks that the domain's `krbtgt` account password has been changed within the last year.

#### Why this matters

The `krbtgt` account key encrypts and signs every Ticket Granting Ticket (TGT) issued by domain controllers, and unlike computer accounts, its password never rotates automatically. If an attacker obtains the `krbtgt` hash (for example, via DCSync or an old NTDS.dit backup), they can forge **Golden Tickets** to impersonate any user with full administrative privileges for as long as that password remains valid.

#### Remediation

Rotate the `krbtgt` password **twice** in a row, because Active Directory retains both the current and previous `krbtgt` keys in password history; a single reset leaves the prior key valid for forging TGTs.

1. Verify that Active Directory replication is healthy across all domain controllers.
2. Perform the first password reset (via **Active Directory Users and Computers** or Microsoft's `New-KrbtgtKeys.ps1` script).
3. Wait for the change to replicate to all domain controllers **and** wait longer than your maximum Kerberos TGT lifetime (10 hours by default; waiting **24 hours** is recommended when not using `New-KrbtgtKeys.ps1`) so existing legitimate TGTs expire naturally.
4. Perform the second password reset to purge the old key from password history.

Alternatively, rotating the `krbtgt` password once every 6 months ensures all prior keys are invalidated within a year.

#### Scope and notes

- **Account identification:** Identifies the domain `krbtgt` account by relative ID (`-502`), so renamed `krbtgt` accounts are still evaluated, and fails if `pwdLastSet` is missing or earlier than one calendar year ago (`AddYears(-1)`—for example, on 28 February in a non-leap year, a password set at the same time on 28 February of the prior leap year is accepted).
- **RODC exclusions:** Only the domain's `krbtgt` account (`-502`) is evaluated; Read-Only Domain Controller accounts (`krbtgt_<number>`) are excluded from this check.
- **Fail-closed on missing data:** If the `krbtgt` account or user accounts cannot be read (every domain has a `-502` account), the check skips rather than passing.
- **Multi-domain forests:** Each run evaluates the scanned domain (or reports the oldest change if multiple domains appear in the snapshot); see [Methodology](../METHODOLOGY.md) for multi-domain guidance.

#### References

- [ANSSI Active Directory checkpoints: Krbtgt account password unchanged for more than a year](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_krbtgt)
- [Microsoft: AD Forest Recovery — Resetting the krbtgt password](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-resetting-the-krbtgt-password)
- [Microsoft: New-KrbtgtKeys.ps1 (archived repository)](https://github.com/microsoftarchive/New-KrbtgtKeys.ps1)

<!--- Results --->

%TestResult%
