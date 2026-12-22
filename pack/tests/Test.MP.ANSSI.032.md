Audits the number of privileged user and computer accounts in the domain against ANSSI's threshold of `50` or `3` times the number of domains in the forest, whichever is higher.

#### Why this matters

An oversized privileged population makes it difficult to track who holds administrative rights and why. Unused or former administrators remain in privileged groups, stale accounts go unreviewed, and accountability breaks down across the domain.

#### Remediation

Reduce privileged memberships to only the accounts that require them, and adopt a role-separated administration model that delegates specific tasks (such as user provisioning or password resets) rather than granting full privileged group membership:

- Keep **operator groups** and **replication groups** empty.
- Keep **Enterprise Admins** and **Schema Admins** empty, populating them only temporarily for operations that require them.
- Keep **service accounts** out of domain-level administrator groups.

#### Scope and notes

- **Counted accounts:** Counts each privileged user or computer account (enabled or disabled) once across direct, nested, and `primaryGroupID` memberships. Excludes the built-in `Administrator` (RID `500`) and domain controller accounts (identified by `SERVER_TRUST_ACCOUNT`, `PARTIAL_SECRETS_ACCOUNT`, Configuration DC entries, or `primaryGroupID` `516`/`521`).
- **Forest-wide vs. single-domain severity:** ANSSI rates Level 1 (`Critical`) when the forest-wide count deduplicated by `sAMAccountName` exceeds the limit, and Level 2 (`High`) when only the forest-wide distinct-account count exceeds it. Because this check audits one domain (where `sAMAccountName` is unique), any over-limit result here fails Level 1 (`Critical`), and the check declares `Critical` severity. In multi-domain forests, run against every domain: sum per-domain distinct counts for Level 2, and collect and deduplicate `sAMAccountName` values across all domains for Level 1 (a passing domain reports only its count without listing names). Forest domain count comes from Maester's forest data (up to 10 domain names shown, which can include lingering cross-references).
- **Incomplete-list skip:** If the count is under the limit, the check skips when any privileged member cannot be followed (other domain/forest, hidden class, unreadable `member`), `primaryGroupID` is missing, a required built-in privileged group is absent, a returned group has no SID (and may be privileged), no user is privileged, or `Administrators`/`Domain Admins` has no readable `member`. In a child domain, recognized forest-root `Enterprise Admins` (`<forest-root-SID>-519`) membership is accepted as out of scope and reported separately rather than causing a skip (other cross-domain members still make the list incomplete). `Schema Admins`, `Enterprise Admins`, and nested groups without readable `member` values are accepted as empty (and named) when `Administrators` and `Domain Admins` are readable, except that groups such as `Domain Users` with accounts found through `primaryGroupID` are reported separately. Over-limit counts still fail even when incomplete.
- **Shared collection mechanics:** Uses read-only LDAP fallback (without `Connect-Maester` credentials), dynamic privileged-group resolution, child-domain/forest-root cross-domain limits, and List Object mode checks as described in [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Large privileged group member count](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_privileged_members)
- [Microsoft Learn: Implementing least-privilege administrative models](https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/implementing-least-privilege-administrative-models)

<!--- Results --->

%TestResult%
