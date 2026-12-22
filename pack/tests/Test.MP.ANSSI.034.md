This test checks that no privileged user account has a Service Principal Name (`servicePrincipalName`) registered, unless it meets ANSSI's strict compensating-control exception.

#### Why this matters

Any authenticated domain user can request a Kerberos service ticket (TGS) for an account with a `servicePrincipalName` and attempt to crack its password offline (**Kerberoasting**). If a privileged user account holds an SPN, an unprivileged attacker can crack its password offline and escalate directly to domain or forest administrator.

#### Remediation

If the account must remain privileged, clear its `servicePrincipalName` attribute and immediately rotate its password:

```powershell
Set-ADUser -Identity <account> -Clear servicePrincipalName
```

If the account represents a service that requires an SPN, remove it from all privileged groups and delegate only the permissions it needs, or migrate the service to a **group Managed Service Account (gMSA)**, which uses a long, random, domain-rotated password.

#### Scope and notes

- **Evaluated accounts:** Enabled and disabled privileged user accounts. Computer accounts—including standalone MSAs (`sMSA`) and group MSAs (`gMSA`), which ANSSI permits—are excluded. Because Maester returns an empty list for both absent and unreadable `servicePrincipalName`, unreadable values cannot be distinguished.
- **ANSSI compensating-control exception:** A privileged user account with an SPN is accepted only when **all four** conditions are verified using fresh LDAP reads (account attributes in one search, PSOs in another):
  1. A resultant Fine-Grained Password Policy (PSO, `msDS-ResultantPSO`) enforces `msDS-MinimumPasswordLength >= 32`.
  2. That PSO enforces password expiration (`msDS-MaximumPasswordAge` is stored as negative 100-nanosecond ticks and evaluated as a positive duration `> 0` and `< 1,095` days; non-negative values are rejected).
  3. The account's password was changed after the PSO was last modified (`pwdLastSet > PSO.whenChanged`).
  4. The account enforces AES-only Kerberos and password expiration without smartcard-only enforcement (`msDS-SupportedEncryptionTypes` enables AES128 or AES256, enables neither DES nor RC4, and `userAccountControl` does not set `USE_DES_KEY_ONLY`, `DONT_EXPIRE_PASSWORD`, or `SMARTCARD_REQUIRED`).
  If PSOs are unreadable or the LDAP search fails, the test fails closed and reports the accounts.
- **Privileged group resolution & fail-closed behavior:** Resolves ANSSI privileged groups by SID using read-only LDAP fallback for `member`, `memberOf`, and `primaryGroupID` (subject to the `Connect-Maester` credential caveat). Child-domain runs cannot enumerate members of forest-root `Enterprise Admins` (run the pack against the forest root domain too). Incomplete group resolution or List Object mode prevents a pass; see [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Privileged accounts with SPN](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_spn_priv)
- [Microsoft: Service principal names](https://learn.microsoft.com/windows/win32/ad/service-principal-names)
- [Microsoft: Group managed service accounts overview](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/group-managed-service-accounts/group-managed-service-accounts/group-managed-service-accounts-overview)

<!--- Results --->

%TestResult%
