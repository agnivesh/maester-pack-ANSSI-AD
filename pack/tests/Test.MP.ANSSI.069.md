This test checks that every read-only domain controller (RODC) `krbtgt_<number>` account is still linked to an RODC computer account.

#### Why this matters

Each RODC uses a dedicated `krbtgt_<number>` account (referenced by the RODC's `msDS-KrbTgtLink` attribute) whose keys sign the Kerberos tickets issued by that RODC. When an RODC is retired without proper metadata cleanup, its `krbtgt_<number>` account remains in the domain—retaining valid ticket-signing keys and creating an unmonitored object.

#### Remediation

1. For each reported `krbtgt_<number>` account, investigate any non-RODC accounts listed in the `Linked by` column before making changes, as they represent spoofed or unexpected `msDS-KrbTgtLink` references.
2. Confirm that no active RODC references the `krbtgt_<number>` account via `msDS-KrbTgtLink` and that no corresponding RODC exists in the `Domain Controllers` OU or AD Sites and Services. (Deleting an in-use `krbtgt_<number>` account stops Kerberos on that RODC.)
3. Delete confirmed orphan accounts. Standard RODC demotion or metadata cleanup removes the linked `krbtgt_<number>` account automatically.

#### Scope and notes

- **Evaluated scope:** Combines Maester's user collection with an LDAP fallback search `(|(msDS-KrbTgtLink=*)(sAMAccountName=krbtgt_*))` (ignores `Connect-Maester` credentials; see [Methodology](../METHODOLOGY.md)), evaluating accounts whose `sAMAccountName` is `krbtgt_` followed strictly by digits (regardless of case or enabled state; excludes `krbtgt` and names like `krbtgt_app`). Non-user objects are excluded unless `objectClass` is unreadable.
- **Spoofed-link protection:** Only `msDS-KrbTgtLink` values on accounts with `PARTIAL_SECRETS_ACCOUNT` in `userAccountControl` (which requires `DS-Install-Replica` to set) clear an orphan; non-RODC accounts pointing to the `krbtgt_<number>` account are listed in the `Linked by` column for investigation. Does not verify whether the linked RODC is still functional.
- **Skip / not-pass conditions:** Passes as having no `krbtgt_` accounts only when neither source finds one (disclosing any accounts found by only one source). An unreadable `msDS-KrbTgtLink` on the RODC leaves the `krbtgt_<number>` account without a valid link and leads to a fail. Skips if users are missing/empty, if the LDAP search fails (even if Maester returned no `krbtgt_` account), or if unassessed accounts exist (e.g., `userAccountControl` unreadable on the only linking account, or Maester users lacking `sAMAccountName` not returned by the search) when no orphan is found (fails with counts if an orphan is found). Does not pass when List Object mode is enabled (`dSHeuristics` 3rd char = `1`) or the Configuration partition is not returned; an absent or unreadable `dSHeuristics` value can still pass with a note (see [Methodology](../METHODOLOGY.md)).

#### References

- [ANSSI Active Directory checkpoints: Orphan RODC krbtgt accounts](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_rodc_orphan_krbtgt)
- [Microsoft Learn: ms-DS-KrbTgt-Link attribute](https://learn.microsoft.com/windows/win32/adschema/a-msds-krbtgtlink)
- [Microsoft Learn: KDC service on an RODC can't start and generates error 1450](https://learn.microsoft.com/troubleshoot/windows-server/windows-security/kdc-service-on-rodc-cant-start-error-1450)
- [Microsoft Learn: Understand default user accounts, KRBTGT account](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-default-user-accounts#krbtgt-account)

<!--- Results --->

%TestResult%
