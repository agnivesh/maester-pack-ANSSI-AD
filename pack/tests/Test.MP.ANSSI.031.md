Audits all user and computer accounts (enabled or disabled) for a `primaryGroupID` below `1000` other than the default for their account type.

#### Why this matters

The `primaryGroupID` attribute grants implicit membership in a domain group without appearing in the group's `member` list in many tools and without triggering standard group-membership change auditing. Built-in groups have RIDs below `1000` (such as Domain Admins at `512`), so an attacker can modify `primaryGroupID` to maintain stealthy privileged access—even on a disabled account that is later re-enabled.

#### Remediation

Investigate when and by whom `primaryGroupID` was modified, then reset it to the default for the account type and grant any legitimate privileges through explicit group membership instead:

- **User accounts:** `513` (Domain Users) or `514` (Domain Guests)
- **Computer accounts:** `515` (Domain Computers)
- **Domain controller accounts:** `516` (Domain Controllers)
- **Read-only domain controller (RODC) accounts:** `521` (Read-only Domain Controllers)

#### Scope and notes

- **Severity and overlap:** Rated **Critical** (ANSSI level 1). `MP.ANSSI.061` audits all non-default `primaryGroupID` values (including `1000` and above); accounts flagged here are also reported by `MP.ANSSI.061`.
- **Account classification:** Users with `514` (Domain Guests) pass per ANSSI and Microsoft Defender for Identity. Writable DCs and RODCs are identified from `userAccountControl` (`SERVER_TRUST_ACCOUNT` and `PARTIAL_SECRETS_ACCOUNT`).
- **Fail-closed and visibility limits:** Computers come from Maester's snapshot; users are queried via LDAP (including `sAMAccountType` and non-default `primaryGroupID` filters to catch class-hidden accounts). The check skips if `Computers` is empty or not returned, or if no `< 1000` deviation is found and the assessment is incomplete (such as unreadable users or missing `primaryGroupID`/type); confirmed `< 1000` findings still fail and report the unassessed accounts. Computers with unreadable `userAccountControl` (`0`) cannot be assessed for `515`/`516`/`521`, and class/type-hidden accounts cannot be assessed for `516`/`521`. Accounts hiding `objectClass` along with `primaryGroupID` (for computers, or both `primaryGroupID` and `sAMAccountType` for users) cannot be seen; in default mode, accounts in containers without `List Contents` cannot be seen, while in List Object mode a reader without `List Contents` can see an object only when `List Object` is granted on both its container and the object.
- **Shared collection mechanics:** Uses read-only LDAP fallback (without `Connect-Maester` credentials) and List Object mode checks as described in [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Accounts with PrimaryGroupID lower than 1000](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_primary_group_id_1000)
- [Microsoft Learn: Primary-Group-ID attribute](https://learn.microsoft.com/windows/win32/adschema/a-primarygroupid)
- [Microsoft Learn: SAM-Account-Type attribute](https://learn.microsoft.com/windows/win32/adschema/a-samaccounttype)
- [Microsoft Learn: Accounts with non-default Primary Group ID](https://learn.microsoft.com/defender-for-identity/security-posture-assessments/accounts#accounts-with-non-default-primary-group-id)
- [Microsoft Learn: Well-known SIDs](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-identifiers#well-known-sids)

<!--- Results --->

%TestResult%
