Audits the domain's built-in `Guest` account (RID `501`, `S-1-5-21-<domain>-501`) to ensure it is disabled.

#### Why this matters

When enabled, the built-in `Guest` account allows unauthenticated network users to log on without a password and access any directory object, file share, or resource permitted to `Guest`, `Domain Guests` (`-514`), `Guests` (`S-1-5-32-546`), or `Everyone` (`S-1-1-0`).

#### Remediation

Disable the `Guest` account:

```powershell
Disable-ADAccount -Identity <Guest account>
```

#### Scope and notes

- **SID-based lookup:** Identifies the account by SID ending in `-501`, so renamed `Guest` accounts are still detected.
- **Fail-closed behavior:** Skips if the `Users` collection is not returned, if no `-501` account is returned, or if `userAccountControl` is missing on the `-501` account (unless another `-501` account is confirmed enabled).

#### References

- [ANSSI Active Directory checkpoints: Guest account enabled](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_guest)
- [Microsoft Learn: Use the UserAccountControl flags to manipulate user account properties](https://learn.microsoft.com/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)

<!--- Results --->

%TestResult%
