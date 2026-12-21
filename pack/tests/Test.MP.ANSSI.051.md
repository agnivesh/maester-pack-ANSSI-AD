This test checks that every member of a privileged group has its `adminCount` attribute set to `1`.

#### Why this matters

When an account is added to a protected group (directly or via nesting), the **SDProp** process on the PDC Emulator copies the `AdminSDHolder` security descriptor onto it and sets `adminCount = 1`. An `adminCount` value of `0` or empty on a privileged account can indicate intentional tampering to hide the account from security monitoring tools, or a `dSHeuristics` configuration that excludes operator groups from `AdminSDHolder` protection—leaving their ACLs exposed to delegation abuse.

#### Remediation

Investigate why `adminCount` is cleared or set to a value other than `1` (such as `0`) on each listed account (for example, recent group addition before the next 60-minute SDProp cycle, manual tampering, or `dSHeuristics` excluding operator groups), then restore it to `1`:

```powershell
Set-ADObject -Identity '<distinguished name>' -Replace @{ adminCount = 1 }
```

#### Scope and notes

- **Evaluated accounts:** Enabled and disabled user and computer accounts that are members of ANSSI privileged groups via the `member` attribute (directly or through nested groups). Accounts privileged only through `primaryGroupID` are excluded because `AdminSDHolder`/SDProp follows `member`.
- **Unreadable vs. unset `adminCount`:** If the LDAP search returns `adminCount` for at least one privileged member, accounts returned without `adminCount` are reported as "not set" (and the count is noted). If `adminCount` is returned for no account at all, those accounts are treated as unassessed rather than reported.
- **Timing & sibling checks:** SDProp runs every 60 minutes by default on the PDC Emulator, so newly added members may briefly lack `adminCount`. `MP.ANSSI.016` checks dangerous `dSHeuristics` values (including operator group exclusions). Orphaned `adminCount = 1` on former privileged accounts is not checked here.
- **Privileged group resolution & fail-closed behavior:** Resolves ANSSI privileged groups by SID using read-only LDAP fallback for `member`, `memberOf`, and `primaryGroupID` (subject to the `Connect-Maester` credential caveat). Child-domain runs cannot enumerate members of forest-root `Enterprise Admins` (run the pack against the forest root domain too). Incomplete group resolution or List Object mode prevents a pass; see [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Privileged groups members having an adminCount attribute which is null or 0](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_privileged_members_no_admincount)
- [Microsoft: Appendix C, protected accounts and groups in Active Directory](https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)
- [Microsoft: Admin-Count attribute](https://learn.microsoft.com/windows/win32/adschema/a-admincount)

<!--- Results --->

%TestResult%
