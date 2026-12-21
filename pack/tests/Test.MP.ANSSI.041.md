Audits all user accounts (enabled or disabled) to ensure no more than `10%` have the `DONT_EXPIRE_PASSWORD` (`0x10000`) flag set in `userAccountControl`.

#### Why this matters

Active Directory enforces periodic password rotation only when passwords are allowed to expire. Non-expiring passwords—commonly set on service or shared accounts without documented rotation procedures—can remain unchanged for over a decade, increasing the risk of credential exposure, password reuse, or offline cracking and giving attackers long-term domain access.

#### Remediation

Clear **Password never expires** (`DONT_EXPIRE_PASSWORD`) on affected accounts and rotate their passwords immediately:

```powershell
Set-ADAccountControl -Identity <account> -PasswordNeverExpires $false
```

- If a population genuinely requires a longer password lifespan, model it explicitly with a Fine-Grained Password Policy (Password Settings Object, PSO) rather than disabling expiration.
- For non-managed (non-gMSA/non-sMSA) service accounts, maintain an inventory tracking owner/team, dependent applications, last rotation date, and a documented password-change procedure.

#### Scope and notes

- **Included accounts:** Counts both enabled and disabled user accounts (disabled accounts retain the flag if re-enabled) and lists up to `100` accounts, oldest password first. Computer accounts are excluded because domain members rotate their own machine passwords automatically (every 30 days by default via Netlogon).
- **Fail-closed behavior:** Skips if user accounts fail to load or return empty. Accounts missing `DONT_EXPIRE_PASSWORD` cannot be assessed; if the `10%` threshold is exceeded even assuming they are compliant, the check fails and reports their count, otherwise it skips. A missing enabled state does not block assessment.
- **Shared collection mechanics:** Uses List Object mode checks as described in [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Accounts with never-expiring passwords](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_dont_expire)
- [Microsoft Learn: Use the UserAccountControl flags to manipulate user account properties](https://learn.microsoft.com/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)
- [Microsoft Learn: Set-ADAccountControl](https://learn.microsoft.com/powershell/module/activedirectory/set-adaccountcontrol)

<!--- Results --->

%TestResult%
