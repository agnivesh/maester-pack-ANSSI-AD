This test checks that every user and computer account in the domain—enabled or disabled—requires Kerberos preauthentication (`DONT_REQ_PREAUTH` not set).

#### Why this matters

When `DONT_REQ_PREAUTH` (`0x400000` in `userAccountControl`) is set, the KDC returns an encrypted TGT (`AS-REP`) to anyone who requests it without proving knowledge of the account's password. Attackers can capture these responses and perform **AS-REP Roasting** to crack weak passwords offline. Pre-created computer accounts are especially vulnerable because their initial password is derived from the computer name until domain join, allowing immediate key guessing.

#### Remediation

Clear `DONT_REQ_PREAUTH` on every account listed in the result (on the **Account** tab in Active Directory Users and Computers or via PowerShell), then rotate the account's password if compromise is possible:

```powershell
Set-ADAccountControl -Identity <account> -DoesNotRequirePreAuth $false
```

If legacy software temporarily prevents enabling preauthentication, upgrade the software and apply compensating controls via a Fine-Grained Password Policy (PSO): enforce a minimum password length of 32 characters and a maximum password age of 3 years, rotate the password after applying the PSO, and enforce AES encryption on the account.

#### Scope and notes

- **Evaluated accounts:** Both enabled and disabled user and computer accounts in the scanned domain are evaluated (disabled accounts retain the flag if re-enabled). Missing enabled state does not prevent assessment.
- **Sibling check:** `MP.ANSSI.018` specifically targets privileged accounts with `DONT_REQ_PREAUTH` set.
- **Fail-closed conditions:** Skips if the user or computer collection fails or returns empty (every domain has both). Accounts with unreadable `DONT_REQ_PREAUTH`—including computer accounts with `userAccountControl = 0`, which indicates an unreadable attribute—cannot be assessed and prevent a pass (skipping if no other findings, or failing with unassessed counts).
- **Visibility limits:** List Object mode (`dSHeuristics` third character = `1`) or missing Configuration data prevents a pass; see [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Kerberos preauthentication disabled](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_kerberos_properties_preauth)
- [Microsoft: Creating a New Computer Account](https://learn.microsoft.com/windows/win32/netmgmt/creating-a-new-computer-account)
- [Microsoft: Use the UserAccountControl flags to manipulate user account properties](https://learn.microsoft.com/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)
- [Microsoft: Set-ADAccountControl](https://learn.microsoft.com/powershell/module/activedirectory/set-adaccountcontrol)

<!--- Results --->

%TestResult%
