This test checks the computer account that Microsoft Entra seamless single sign-on (Seamless SSO) creates in Active Directory, `AZUREADSSOACC$`: its password age, delegation set on or to it, and its Kerberos encryption types.

This check is not part of the ANSSI checklist. It was added because the Kerberos key of this account is shared with Microsoft Entra ID: whoever holds it can forge Kerberos tickets that sign in as any synchronized user, so a stolen key gives a lasting way into the cloud from the on-premises directory. Microsoft warns about this in the Seamless SSO documentation and asks for the key to be changed regularly, and for delegation to be off.

#### Remediation action

Roll over the Kerberos decryption key with the cmdlet that Microsoft documents, on the server that runs Microsoft Entra Connect, once per forest, and repeat it at least every 30 days:

```powershell
$creds = Get-Credential
Update-AzureADSSOForest -OnPremCredentials $creds
```

Do not run it more than once per forest in a row: Seamless SSO stops working until the issued Kerberos tickets expire. Remove delegation settings from the account, and from any other account whose `msDS-AllowedToDelegateTo` names the service names of the feature (the test does not look for such accounts). To move from RC4 to AES, roll over the key first, then set the encryption types of the account (Microsoft: the key must be rolled before the type is changed).

#### How the test works

The test searches the domain for the account by its name (`AZUREADSSOACC$`) and by the service principal names that Seamless SSO registers, written out in full so that the directory can use its index: `HTTP/`, `HOST/` and `RestrictedKrbHost/` with `autologon.microsoftazuread-sso.com`, and `HTTP/` and `HOST/` with `aadg.windows.net.nsatc.net`. Microsoft says only that "a number of Kerberos service principal names" are created and does not list them. These names come from published descriptions of the account (a 2017 analysis by Steve Syfuhs and a 2025 deep dive by Shaked Ilan), so an installation that registered others would still be found by its name. The SPN search finds an account that was renamed. Every account found is judged.

The test fails when an account has at least one of these:

- **Password older than 30 days, or never set.** Microsoft asks for the key to be rolled over at least every 30 days ("highly recommend"). Microsoft's own wording is that the password of the account "isn't automatically updated every 30 days": the change is manual, so most installations fail this test until someone runs the cmdlet. This is a real finding, not noise, and the steps are in the remediation section above. The age is measured with the time of the domain controller that answered, not with the clock of the machine running Maester. This test follows Microsoft's own statement, not a longer limit. The Defender for Identity assessment "Change password for Microsoft Entra seamless SSO account" uses 90 days; the test uses it only to raise the severity.
- **Delegation set on the account.** `TRUSTED_FOR_DELEGATION` or `TRUSTED_TO_AUTH_FOR_DELEGATION` in `userAccountControl`, or a value in `msDS-AllowedToDelegateTo`.
- **Resource-based delegation to the account.** An allowed principal in `msDS-AllowedToActOnBehalfOfOtherIdentity`. The result names the principals.
- **No AES type.** `msDS-SupportedEncryptionTypes` is set and has neither AES bit: RC4 only, DES only, or feature bits only. RC4 next to AES is shown as a note and does not fail.

A `msDS-SupportedEncryptionTypes` that is not set is shown as a note, never as RC4: the directory does not show which type is used then. Microsoft says the default type of the domain changes from RC4 to AES-256 with the July 2026 Windows Server update, so the result depends on the update level of the domain controllers.

Severity: the check is rated High. The result is Medium when the only problem is a password from 31 to 90 days old, because the key is stale but the account is otherwise as Microsoft asks. It is High for a password more than 90 days old or never set, for any delegation on or to the account, and for an encryption type set without AES. With several accounts, the worst one decides.

Not checked: who may change the account, and whether another account is allowed to delegate to the service names of the feature (an `msDS-AllowedToDelegateTo` on another account that names them is not looked for; only the account itself and the resource-based delegation to it are read). Microsoft asks that only Domain Admins manage the account and that no other account has delegation permissions on it. The test does not read the permissions of the account.

A value the verdict needs that was not read (`pwdLastSet`, `userAccountControl`, or a delegation descriptor that cannot be parsed) is never a pass. When another problem is found, the test fails and names what was not assessed; otherwise it is skipped.

The test passes, and says so, when the search worked and found no such account: the feature is not used in this domain. Seamless SSO creates one account per forest, in the domain that Microsoft Entra Connect uses, so run the pack against that domain. The test is skipped when the search or the time of the domain controller cannot be read, and when List Object mode (third character of `dSHeuristics`) may hide the account.

The pack reads as the identity that runs Maester and the result names it.

A default Windows Server 2022 or 2025 domain without Seamless SSO passes. A domain with Seamless SSO and no rollover fails, and most real installations are in that state. This is inferred from the documentation and is not yet confirmed in a lab.

#### Related links

- [Microsoft Learn: Microsoft Entra seamless single sign-on, technical deep dive](https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-sso-how-it-works)
- [Microsoft Learn: Seamless SSO frequently asked questions (rolling over the key)](https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-sso-faq)
- [Microsoft Learn: Defender for Identity, hybrid security posture assessments](https://learn.microsoft.com/defender-for-identity/security-posture-assessments/hybrid-security)
- [Microsoft Learn: Quickstart: Seamless SSO (roll over keys)](https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-sso-quick-start#roll-over-keys)

<!--- Results --->

%TestResult%
