This test checks that the domain rotates the passwords of accounts that require a smart card.

An account with the "Smart card is required for interactive logon" option (`SMARTCARD_REQUIRED`) gets a random password hash when the option is set, and the user never types a password. Unless the domain rotates it, that hash never changes. An attacker who steals the hash can use it for as long as the account exists. When the `msDS-ExpirePasswordsOnSmartCardOnlyAccounts` attribute of the domain root is TRUE, the domain controllers give these accounts a new random password when it expires under the password policy.

#### Remediation action

Set the attribute on the root of each domain, even if smart cards are not used yet. In Active Directory Administrative Center, open the properties of the domain and select "Enable rolling of expiring NTLM secrets during sign on for users who are required to use Windows Hello for Business or smart card for interactive logon", or run:

```powershell
Set-ADObject -Identity (Get-ADDomain).DistinguishedName `
    -Replace @{ 'msDS-ExpirePasswordsOnSmartCardOnlyAccounts' = $true }
```

The attribute takes effect only at the Windows Server 2016 domain functional level or above. Microsoft enables it by default in new domains; domains raised from a lower level need the change.

#### How the test works

Maester does not collect the attribute, so the pack reads it from the domain root with one
read-only LDAP search: base scope on the domain naming context, filter `(objectClass=domainDNS)`,
attributes `msDS-Behavior-Version` (the domain functional level) and
`msDS-ExpirePasswordsOnSmartCardOnlyAccounts`. The search uses the domain controller and the TLS
mode of Maester's connection and binds with no credential, as the identity that runs Maester; the
result names that identity. When Maester was given a credential, the pack cannot use it, and the
result says so.

The test passes when the attribute is TRUE, and fails when it is FALSE, holds another value, or is
not set. An identity that cannot read the attribute sees it as not set: the test then fails, it
does not pass.

The test does not look for accounts that require a smart card, and it does not check the password
policy that decides when their passwords expire.

The test does not pass on data it could not read. It is skipped when:

- Maester did not return the domain;
- the read of the domain root fails, or returns no entry (every domain has one, so an empty answer
  points to missing read access);
- the functional level was not read or is not a number;
- the domain functional level is below Windows Server 2016 (level 7), where the attribute has no
  effect. ANSSI-AD-017 reports the functional level.

#### Related links

- [ANSSI Active Directory checkpoints: Missing password expiration for smart card users](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_smartcard_expire_passwords)
- [Microsoft: What's new in Windows Server 2016, rolling public key only user's NTLM secrets](https://learn.microsoft.com/windows-server/get-started/whats-new-in-windows-server-2016#rolling-public-key-only-users-ntlm-secrets)
- [Microsoft: Smart card is required for interactive logon](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-default-user-accounts#settings-for-default-local-accounts-in-active-directory)

<!--- Results --->

%TestResult%
