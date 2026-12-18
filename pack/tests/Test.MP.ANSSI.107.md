This test checks the computer account that Microsoft Entra seamless single sign-on (Seamless SSO) creates in Active Directory, `AZUREADSSOACC$`: its password age, delegation set on or to it, and its Kerberos encryption types.

This check is not part of the ANSSI checklist. It was added because the Kerberos key of this account is shared with Microsoft Entra ID: whoever holds it can forge Kerberos tickets that sign in as any synchronized user, so a stolen key gives a lasting way into the cloud from the on-premises directory. Microsoft warns about this in the Seamless SSO documentation and asks for the key to be changed regularly, and for delegation to be off.

#### Remediation action

Roll over the Kerberos decryption key with the cmdlet that Microsoft documents, on the server that runs Microsoft Entra Connect, once per forest, and repeat it at least every 30 days:

```powershell
$creds = Get-Credential
Update-AzureADSSOForest -OnPremCredentials $creds
```

Do not run it more than once per forest in a row: Seamless SSO stops working until the issued Kerberos tickets expire. Remove delegation settings from the account and from any other account that is allowed to delegate to it. To move from RC4 to AES, roll over the key first, then set the encryption types of the account (Microsoft: the key must be rolled before the type is changed).

#### How the test works

The test searches the domain for the account by its name (`AZUREADSSOACC$`) and by service principal names that hold one of the host names Microsoft lists for the feature: `autologon.microsoftazuread-sso.com`, `aadg.windows.net.nsatc.net` and, for Azure Government, `autologon.microsoft.us`. The SPN search finds an account that was renamed. Every account found is judged. The exact SPN strings are not given in the Microsoft pages read, so the search matches the host names.

The test fails when an account has at least one of these:

- **Password older than 30 days, or never set.** Microsoft asks for the key to be rolled over at least every 30 days ("highly recommend"). The rollover is manual, so a forest that installed Seamless SSO and never ran the cmdlet fails 30 days later. This is a real finding. The age is measured with the time of the domain controller that answered, not with the clock of the machine running Maester. This test follows Microsoft's own statement, not a longer limit.
- **Delegation set on the account.** `TRUSTED_FOR_DELEGATION` or `TRUSTED_TO_AUTH_FOR_DELEGATION` in `userAccountControl`, or a value in `msDS-AllowedToDelegateTo`.
- **Resource-based delegation to the account.** An allowed principal in `msDS-AllowedToActOnBehalfOfOtherIdentity`. The result names the principals.
- **No AES type.** `msDS-SupportedEncryptionTypes` is set and has neither AES bit: RC4 only, DES only, or feature bits only. RC4 next to AES is shown as a note and does not fail.

A `msDS-SupportedEncryptionTypes` that is not set is shown as a note, never as RC4: the directory does not show which type is used then. Microsoft says the default type of the domain changes from RC4 to AES-256 with the July 2026 Windows Server update, so the result depends on the update level of the domain controllers.

Not checked: who may change the account. Microsoft asks that only Domain Admins manage the account and that no other account has delegation permissions on it. The test does not read the permissions of the account.

A value the verdict needs that was not read (`pwdLastSet`, `userAccountControl`, or a delegation descriptor that cannot be parsed) is never a pass. When another problem is found, the test fails and names what was not assessed; otherwise it is skipped.

The test passes, and says so, when the search worked and found no such account: the feature is not used in this domain. Seamless SSO creates one account per forest, in the domain that Microsoft Entra Connect uses, so run the pack against that domain. The test is skipped when the search or the time of the domain controller cannot be read, and when List Object mode (third character of `dSHeuristics`) may hide the account.

The pack reads as the identity that runs Maester and the result names it.

A default Windows Server 2022 or 2025 domain without Seamless SSO passes. A domain with Seamless SSO and no rollover fails. This is inferred from the documentation and is not yet confirmed in a lab.

#### Related links

- [Microsoft Learn: Microsoft Entra seamless single sign-on, technical deep dive](https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-sso-how-it-works)
- [Microsoft Learn: Seamless SSO frequently asked questions (rolling over the key)](https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-sso-faq)
- [Microsoft Learn: Quickstart: Seamless SSO (roll over keys)](https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-sso-quick-start#roll-over-keys)

<!--- Results --->

%TestResult%
