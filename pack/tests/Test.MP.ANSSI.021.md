This test checks that every privileged account—including the built-in Administrator account (RID 500)—has changed its password within the last 3 years (`pwdLastSet`).

#### Why this matters

Stale passwords on privileged accounts give attackers who previously obtained a password or NT hash—through past compromises, credential dumping, or weak encryption—persistent administrative access to the domain. ANSSI requires privileged group members and the built-in break-glass Administrator account to rotate passwords at least once every 3 years.

#### Remediation

Rotate the password of each account in the result, and ensure the applicable domain policy or Fine-Grained Password Policy (PSO) enforces expiration at least every 3 years (and that `DONT_EXPIRE_PASSWORD` is cleared, see `MP.ANSSI.015`). Avoid overly short lifetimes that encourage predictable passwords.

Verify that the built-in Administrator account remains functional and its break-glass procedure is current, and disable or remove unused privileged accounts from privileged groups.

#### Scope and notes

- **Evaluated accounts:** Both enabled and disabled privileged user and computer accounts, plus the built-in Administrator account (RID 500, even if removed from privileged groups, labeled `Built-in Administrator (RID 500)`). If Maester does not return the RID 500 account, the test does not pass.
- **Unreadable or zero `pwdLastSet`:** Accounts with unreadable `pwdLastSet` or `pwdLastSet = 0` (must change password at next logon) have no date and cannot be assessed.
- **Sibling checks:** `MP.ANSSI.015` checks `DONT_EXPIRE_PASSWORD`, `MP.ANSSI.050` audits password policies on privileged accounts, and `MP.ANSSI.045` checks the `krbtgt` password age.
- **Privileged group resolution & fail-closed behavior:** Resolves ANSSI privileged groups by SID using read-only LDAP fallback for `member`, `memberOf`, and `primaryGroupID` (subject to the `Connect-Maester` credential caveat). Child-domain runs cannot enumerate members of forest-root `Enterprise Admins` (run the pack against the forest root domain too). Incomplete group resolution or List Object mode prevents a pass; see [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Privileged account passwords age too old](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_password_change_priv)
- [Microsoft: Pwd-Last-Set attribute](https://learn.microsoft.com/windows/win32/adschema/a-pwdlastset)
- [Microsoft: Appendix B, privileged accounts and groups in Active Directory](https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-b--privileged-accounts-and-groups-in-active-directory)

<!--- Results --->

%TestResult%
