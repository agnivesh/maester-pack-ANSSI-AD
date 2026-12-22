This test checks that no account other than a writable domain controller is trusted for Kerberos unconstrained delegation (`TRUSTED_FOR_DELEGATION`).

#### Why this matters

An account configured for **Unconstrained Delegation** (`0x80000` in `userAccountControl`) receives a copy of the Kerberos Ticket Granting Ticket (TGT) of every user who authenticates to it. An attacker who compromises such an account—often combined with authentication coercion (such as PrinterBug or PetitPotam)—can harvest a Domain Admin or DC TGT from memory and impersonate that identity across the entire domain or forest.

#### Remediation

For each account in the result, remove the `TRUSTED_FOR_DELEGATION` flag on the **Delegation** tab in Active Directory Users and Computers by selecting **Do not trust this user/computer for delegation** or **Trust this user/computer for delegation to specified services only**, or run PowerShell:

```powershell
Set-ADAccountControl -Identity <account> -TrustedForDelegation $false
```

If delegation is required, migrate to Kerberos constrained delegation or resource-based constrained delegation (RBCD).

#### Scope and notes

- **Exemptions:** Only writable domain controllers are exempt (`SERVER_TRUST_ACCOUNT` `0x2000` set and `PARTIAL_SECRETS_ACCOUNT` `0x4000000` clear in `userAccountControl`, plus a writable `nTDSDSA` NTDS Settings reference in the Configuration partition; typical `userAccountControl` is `0x82000`).
- **Reported anomalies:** Read-only domain controllers (`nTDSDSARO`, typical `userAccountControl` `0x5001000`) with `TRUSTED_FOR_DELEGATION`, and computers with inconsistent DC indicators (`SERVER_TRUST_ACCOUNT` without a writable `nTDSDSA` entry, or Domain Controllers primary group / writable `nTDSDSA` without the flag) are reported; `MP.ANSSI.006` audits the DC inconsistency itself.
- **Disabled accounts and scope:** Disabled accounts are reported because the flag persists if re-enabled. Constrained delegation, `TRUSTED_TO_AUTH_FOR_DELEGATION`, and RBCD are excluded. Only accounts in the scanned domain are evaluated.
- **Fail-closed conditions:** Skips if users, computers, or DC entries fail to load or return empty. Accounts with unreadable `userAccountControl` prevent a pass (skipping if no other findings, or failing with unassessed counts).
- **Visibility limits:** List Object mode (`dSHeuristics` third character = `1`) or missing Configuration data prevents a pass; see [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Unconstrained authentication delegation](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_delegation_t4d)
- [Microsoft: Kerberos constrained delegation overview](https://learn.microsoft.com/windows-server/security/kerberos/kerberos-constrained-delegation-overview)
- [Microsoft: Use the UserAccountControl flags to manipulate user account properties](https://learn.microsoft.com/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)
- [Microsoft: Active Directory replication error 8453 (typical DC userAccountControl values)](https://learn.microsoft.com/troubleshoot/windows-server/active-directory/replication-error-8453)
- [Microsoft Defender for Identity: Unsecure Kerberos delegation](https://learn.microsoft.com/defender-for-identity/security-posture-assessments/accounts#unsecure-kerberos-delegation)
- [Microsoft: MS-SAMR userAccountControl](https://learn.microsoft.com/openspecs/windows_protocols/ms-samr/a2ad3e15-b839-49dc-9fa2-ee81b85bdcb1)
- [Microsoft: MS-ADTS msDS-isRODC](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/314967d0-e0c6-4c1f-bca1-b3265f781d78)

<!--- Results --->

%TestResult%
