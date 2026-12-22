Audits all user and computer accounts (enabled or disabled) for any `primaryGroupID` other than the default for their account type.

#### Why this matters

`primaryGroupID` grants implicit group membership that does not appear in `member` lists in many interfaces and does not generate standard group-membership change audit events. Attackers can modify `primaryGroupID` to grant stealthy access or conceal group membership without triggering monitoring.

#### Remediation

Investigate when and by whom `primaryGroupID` was changed, then reset it to the default for the account type and add the account as an explicit group member if access is legitimately required (note that this check does not verify whether explicit group membership is already present):

- **User accounts:** `513` (Domain Users) or `514` (Domain Guests)
- **Computer accounts:** `515` (Domain Computers)
- **Domain controller accounts:** `516` (Domain Controllers)
- **Read-only domain controller (RODC) accounts:** `521` (Read-only Domain Controllers)

#### Scope and notes

- **Overlap:** Reports every modified `primaryGroupID` regardless of value; accounts with values below `1000` are also reported at higher severity by `MP.ANSSI.031`.
- **Account classification:** Users with `514` (Domain Guests) pass per ANSSI and Microsoft Defender for Identity. Writable DCs and RODCs are identified from `userAccountControl` (`SERVER_TRUST_ACCOUNT` and `PARTIAL_SECRETS_ACCOUNT`).
- **Fail-closed and visibility limits:** Computers come from Maester's snapshot; users are queried via LDAP (including `sAMAccountType` and non-default `primaryGroupID` filters to catch class-hidden accounts). The check skips if `Computers` is empty or not returned, or if no deviation is found and the assessment is incomplete (such as unreadable users or missing `primaryGroupID`/type); confirmed deviations still fail and report the unassessed accounts. Computers with unreadable `userAccountControl` (`0`) cannot be assessed for `515`/`516`/`521`, and class/type-hidden accounts cannot be assessed for `516`/`521`. Accounts hiding `objectClass` along with `primaryGroupID` (for computers, or both `primaryGroupID` and `sAMAccountType` for users) cannot be seen; in default mode, accounts in containers without `List Contents` cannot be seen, while in List Object mode a reader without `List Contents` can see an object only when `List Object` is granted on both its container and the object.
- **Shared collection mechanics:** Uses read-only LDAP fallback (without `Connect-Maester` credentials) and List Object mode checks as described in [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Accounts with modified PrimaryGroupID](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_primary_group_id_nochange)
- [Microsoft Learn: Primary-Group-ID attribute](https://learn.microsoft.com/windows/win32/adschema/a-primarygroupid)
- [Microsoft Learn: SAM-Account-Type attribute](https://learn.microsoft.com/windows/win32/adschema/a-samaccounttype)
- [Microsoft Learn: Accounts with non-default Primary Group ID](https://learn.microsoft.com/defender-for-identity/security-posture-assessments/accounts#accounts-with-non-default-primary-group-id)

<!--- Results --->

%TestResult%
