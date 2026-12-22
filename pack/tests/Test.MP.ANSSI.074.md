Checks that `msDS-ExpirePasswordsOnSmartCardOnlyAccounts` is set to `TRUE` on the domain root so that passwords of smart-card-required accounts are configured to expire and roll automatically.

#### Why this matters

When an account has `Smart card is required for interactive logon` (`SMARTCARD_REQUIRED`) enabled, its NTLM/Kerberos password hash is randomized once and—by default—never expires or rotates. If `msDS-ExpirePasswordsOnSmartCardOnlyAccounts` is `FALSE` or unset, an attacker who obtains that static hash (for example, from an `NTDS.dit` dump or DCSync) retains valid NTLM/Kerberos credentials indefinitely, even though the user signs in with a smart card.

#### Remediation

1. Ensure the domain functional level is **Windows Server 2016** (level `7`) or higher (`MP.ANSSI.017` reports the current functional level).
2. Enable automatic password expiration and rolling for smart-card-only accounts via PowerShell:
   ```powershell
   Set-ADDomain -Identity (Get-ADDomain).DistinguishedName -PublicKeyRequiredPasswordRolling $true
   ```
   (Or set `msDS-ExpirePasswordsOnSmartCardOnlyAccounts` to `TRUE` on the domain naming context root using `Set-ADObject`.)

#### Scope and notes

- **Read-only LDAP query:** Maester does not collect `msDS-ExpirePasswordsOnSmartCardOnlyAccounts`, so the pack queries the domain naming context root (`Base` scope, filter `(objectClass=domainDNS)`, attributes `msDS-Behavior-Version` and `msDS-ExpirePasswordsOnSmartCardOnlyAccounts`) as the scanning identity per [Methodology](../METHODOLOGY.md).
- **Password-policy limitation:** This check reads only the domain root's `msDS-ExpirePasswordsOnSmartCardOnlyAccounts` attribute and reads neither individual accounts nor their password policies. A `TRUE` setting enables rolling, but the account's effective password policy determines when its password expires, so a pass does not confirm that every smart-card account's password will roll.
- **Fail-closed evaluation:** Fails if `msDS-ExpirePasswordsOnSmartCardOnlyAccounts` is `FALSE`, holds any value other than `TRUE`, or is not set/unreadable (an identity lacking read permission sees it as unset and fails rather than passing).
- **Skip conditions:** Skips if the domain is missing from Maester's snapshot, the domain-root read fails or returns no entry, `msDS-Behavior-Version` is missing or non-numeric, or the domain functional level is below Windows Server 2016 (level `7`, where the attribute does not take effect).

#### References

- [ANSSI Active Directory checkpoints: Missing password expiration for smart card users](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_smartcard_expire_passwords)
- [Microsoft Learn: Set-ADDomain (-PublicKeyRequiredPasswordRolling)](https://learn.microsoft.com/powershell/module/activedirectory/set-addomain)
- [Microsoft Learn: Windows Server 2016 domain-wide updates (Operation 88)](https://learn.microsoft.com/windows-server/identity/ad-ds/deploy/domain-wide-updates#windows-server-2016-domain-wide-updates)

<!--- Results --->

%TestResult%