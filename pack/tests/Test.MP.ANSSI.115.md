This test checks that user accounts with DCSync permissions on the domain naming context root do not have a `servicePrincipalName` (SPN).

This check is not part of the ANSSI checklist. It follows Microsoft's guidance in *Detecting and mitigating Active Directory compromises*: user objects configured with an SPN should not hold DCSync permissions.

#### Why this matters

Any authenticated domain user can request a Kerberos service ticket (TGS) for an account that has an SPN, whether the account is enabled or disabled. Because the ticket is encrypted with a key derived from the account's password, an attacker can crack it offline (Kerberoasting, MITRE ATT&CK `T1558.003`).

If that user account also holds DCSync permissions (`DS-Replication-Get-Changes` and `DS-Replication-Get-Changes-All`, `AllExtendedRights`, or `GenericAll` on the domain naming context root), compromising its password lets the attacker impersonate a domain controller and replicate password hashes and Kerberos keys for any account in the domain (`T1003.006`), including `krbtgt`.

#### Remediation

1. **Remove SPNs from user accounts that require DCSync**, or migrate the service to a group Managed Service Account (gMSA) or computer account:

   ```powershell
   # Clear all SPNs from a user account
   Set-ADUser -Identity '<SamAccountName>' -Clear servicePrincipalName

   # Or remove a specific SPN
   Set-ADUser -Identity '<SamAccountName>' -ServicePrincipalNames @{ Remove = '<SPN>' }
   ```

2. **Remove unnecessary DCSync permissions** from user accounts or groups containing SPN-bearing users (for example, remove the user from `Domain Admins`, `Administrators`, or `Enterprise Admins`, or remove custom `DS-Replication-Get-Changes` / `DS-Replication-Get-Changes-All` ACEs on the domain naming context root).

#### Scope and notes

- **Evaluated permissions:** Non-`InheritOnly` Allow ACEs on `DefaultNamingContext` (`domainDNS`) granting `GenericAll` (`0x10000000` / `0xF01FF`), `AllExtendedRights` (`0x100`), `DS-Replication-Get-Changes` (`1131f6aa-9c07-11d1-f79f-00c04fc2dcd2`), `DS-Replication-Get-Changes-All` (`1131f6ad-9c07-11d1-f79f-00c04fc2dcd2`), or `DS-Replication-Get-Changes-In-Filtered-Set` (`89e95b76-444d-4c62-991a-0facbeda640c`), respecting earlier `Deny` ACEs in DACL order.
- **Effective DCSync:** User accounts are flagged when they hold `GenericAll`, `AllExtendedRights`, or both `DS-Replication-Get-Changes` and `DS-Replication-Get-Changes-All` (across direct ACEs, group memberships, and broad built-in trustees such as `Authenticated Users`, `Everyone`, `Users`, or `Domain Users`). Accounts holding only `DS-Replication-Get-Changes`, only `DS-Replication-Get-Changes-All`, or `DS-Replication-Get-Changes-In-Filtered-Set` without full secret replication are not flagged.
- **Exclusions:** Built-in `S-1-5-9` (`Enterprise Domain Controllers`) and `S-1-5-18` (`LOCAL_SYSTEM`) ACEs are excluded, as are computer accounts (including Domain Controllers and RODCs), `krbtgt` / RODC `krbtgt_*` accounts, MSAs, and gMSAs. In a child domain, the forest root's `Enterprise Admins` (`<forest root SID>-519`) is recognized and noted without causing a skip.
- **No PSO/AES exemption:** Unlike `MP.ANSSI.034`, any user account with DCSync permissions and an SPN is reported regardless of fine-grained password policy or Kerberos encryption settings.
- **Fail-closed:** The test skips when the domain DACL or group memberships cannot be read, or when zero findings are accompanied by unresolved DCSync trustees/members, privileged-list completeness gaps, `ListObject` mode (`dSHeuristics`), or unreadable `primaryGroupID` values.

#### References

- [Microsoft: DS-Replication-Get-Changes](https://learn.microsoft.com/windows/win32/adschema/r-ds-replication-get-changes)
- [Microsoft: DS-Replication-Get-Changes-All](https://learn.microsoft.com/windows/win32/adschema/r-ds-replication-get-changes-all)
- [Microsoft: DS-Replication-Get-Changes-In-Filtered-Set](https://learn.microsoft.com/windows/win32/adschema/r-ds-replication-get-changes-in-filtered-set)
- [Microsoft: Domain-DNS class](https://learn.microsoft.com/windows/win32/adschema/c-domaindns)
- [Microsoft: Service-Principal-Name attribute](https://learn.microsoft.com/windows/win32/adschema/a-serviceprincipalname)
- [Microsoft: User-Account-Control attribute](https://learn.microsoft.com/windows/win32/adschema/a-useraccountcontrol)
- [Microsoft: Understand security identifiers](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-identifiers)

<!--- Results --->

%TestResult%
