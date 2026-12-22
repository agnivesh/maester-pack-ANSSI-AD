This test checks that all privileged user accounts, including the built-in `Administrator` account (RID 500), have the `NOT_DELEGATED` (`0x100000`) flag set in `userAccountControl` ("Account is sensitive and cannot be delegated").

This check is not part of the ANSSI checklist.

#### Why this matters

Without `NOT_DELEGATED` set on a privileged user account, if that account authenticates to a service configured for unconstrained Kerberos delegation (`TRUSTED_FOR_DELEGATION`, `0x80000`), the Key Distribution Center (KDC) marks the service ticket with `OK-AS-DELEGATE` and the client forwards a copy of its Ticket Granting Ticket (TGT) to the host in the `AP-REQ`. An attacker who compromises that host (for example, by dumping credentials from LSASS) can extract the TGT and impersonate the privileged user across the domain. Setting `NOT_DELEGATED` prevents the KDC from issuing a forwardable TGT (`AS-REP`/`TGS-REP` forwardable flag) and also blocks constrained delegation of the user's identity.

#### Remediation

Set the **Account is sensitive and cannot be delegated** option (`NOT_DELEGATED`, `0x100000`) on each listed privileged user account:

- **PowerShell (`ActiveDirectory` module):**
  ```powershell
  Set-ADAccountControl -Identity <SamAccountName> -AccountNotDelegated $true
  # or for user objects:
  Set-ADUser -Identity <SamAccountName> -AccountNotDelegated $true
  ```
- **Active Directory Users and Computers (ADUC):** Open the user's **Properties** > **Account** tab > **Account options** > check **Account is sensitive and cannot be delegated**.
- **Active Directory Administrative Center (ADAC):** Open the user's **Account** section > check **Account is sensitive and cannot be delegated**.

#### Scope and notes

- **Included accounts:** All user accounts (`Kind -eq 'User'`) that are members (directly, through nested groups, or via `primaryGroupID`) of ANSSI's privileged groups, plus the built-in `Administrator` account (RID 500) even if removed from privileged groups. Both enabled and disabled accounts are evaluated because a disabled account can be re-enabled.
- **Windows defaults:** By default, Windows does not set `NOT_DELEGATED` on `Administrator` (RID 500) or standard user accounts (`NORMAL_ACCOUNT`, `0x200`).
- **Excluded accounts:** Computer accounts, including Domain Controllers (RID 516), managed service accounts (`gMSA`, `MSA`, `dMSA`), the domain `krbtgt` account (RID 502), and RODC `krbtgt_<number>` accounts are excluded. Any privileged `gMSA` not used for delegation can be protected separately with `Set-ADServiceAccount -Identity <name> -AccountNotDelegated $true`.
- **Protected Users overlap:** Members of `Protected Users` (RID 525) have delegation blocked by the KDC on Windows Server 2012 R2 and later domain functional levels (`MP.ANSSI.062`). Setting `NOT_DELEGATED` provides defense-in-depth regardless of functional level and remains effective if the account is removed from `Protected Users`.
- **Child domains:** In a child domain, `Administrators` holds the `Enterprise Admins` group of the forest root by default. A domain controller of the child domain does not hold the members of that group, so they are not checked there (every pass and every failure notes this, and this group alone does not make the list incomplete). **Run the pack against the forest root domain too.**
- **Fail-closed evaluation:** If `userAccountControl` cannot be read for an account, or if the privileged account list may be incomplete (for example, List Object mode is on, configuration was not returned, RID 500 was not returned, or a member could not be resolved), the test will not pass; it skips when no findings are confirmed, or fails with the unreadable count noted.

#### References

- [Microsoft: User-Account-Control attribute](https://learn.microsoft.com/windows/win32/adschema/a-useraccountcontrol)
- [Microsoft: Use the UserAccountControl flags to manipulate user account properties](https://learn.microsoft.com/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)
- [Microsoft: Set-ADAccountControl](https://learn.microsoft.com/powershell/module/activedirectory/set-adaccountcontrol?view=windowsserver2025-ps)
- [Microsoft: Set-ADUser](https://learn.microsoft.com/powershell/module/activedirectory/set-aduser?view=windowsserver2025-ps)
- [Microsoft: Set-ADServiceAccount](https://learn.microsoft.com/powershell/module/activedirectory/set-adserviceaccount?view=windowsserver2025-ps)
- [Microsoft Defender for Identity: Ensure privileged accounts are not delegated](https://learn.microsoft.com/defender-for-identity/security-posture-assessments/accounts#ensure-privileged-accounts-are-not-delegated)
- [Microsoft: How to Configure Protected Accounts](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/how-to-configure-protected-accounts#protected-users)

<!--- Results --->

%TestResult%