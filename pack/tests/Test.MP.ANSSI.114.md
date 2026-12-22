This test checks that the default domain password policy enforces an account lockout threshold (`1` to `5` invalid logon attempts) and a minimum password length of at least `15` characters.

This check is not part of the ANSSI checklist. It follows the ASD/ACSC guidance *Detecting and mitigating Active Directory compromises* (September 2026) on mitigating password spraying.

#### Why this matters

A freshly promoted Active Directory domain defaults to `lockoutThreshold = 0` (account lockout disabled) and `minPwdLength = 7`. Without an account lockout threshold, an attacker can run unlimited password-spraying attempts across domain accounts without triggering lockouts. Short minimum password lengths make spraying and offline cracking of captured password hashes significantly easier.

#### Remediation

Configure the `Default Domain Policy` GPO (or the domain-linked GPO that defines account policies) using Group Policy Management (`gpmc.msc`) under `Computer Configuration\Policies\Windows Settings\Security Settings\Account Policies`:

1. Under **Account Lockout Policy**, set **Account lockout threshold** to `5` (or `1`–`5` invalid logon attempts), **Account lockout duration** to `30` minutes (avoid `0` unless manual unlock is required), and **Reset account lockout counter after** to `30` minutes.
2. Under **Password Policy**, set **Minimum password length** to `15` characters. In `gpmc.msc`, `Minimum password length` is capped at `14` unless *Relax minimum password length limits* is enabled (available on Windows 11 22H2+ and Windows Server 2022+); without that ADMX setting, configure `15` via `Set-ADDefaultDomainPasswordPolicy` or ADSI if no domain GPO overrides it.

If no domain-linked GPO defines these settings, you can also update the domain root object with the Active Directory PowerShell module (note that a domain-linked GPO defining these settings overwrites direct `Set-ADDefaultDomainPasswordPolicy` changes on policy refresh):

```powershell
Set-ADDefaultDomainPasswordPolicy -Identity <domain> `
    -LockoutThreshold 5 `
    -LockoutDuration 00:30:00 `
    -LockoutObservationWindow 00:30:00 `
    -MinPasswordLength 15
```

#### Scope and notes

- Maester's `Domain` snapshot includes `lockoutThreshold`, `lockoutDuration`, and `minPwdLength`, but does not include `lockOutObservationWindow`; the check reads all four policy attributes (`lockoutThreshold`, `minPwdLength`, `lockoutDuration`, `lockOutObservationWindow`) together via a single Base-scope read-only LDAP query on the domain naming context as the identity running Maester.
- If `Domain` or `ProtocolEvidence` is missing, the LDAP search fails, no domain root is returned, or `lockoutThreshold` or `minPwdLength` is missing or unparseable, the test skips fail-closed.
- Fine-grained password policies (PSOs) are out of scope for this domain-root check; privileged-account password policies are evaluated by `MP.ANSSI.050`.
- The built-in `Administrator` account (RID 500) is exempt from account lockout by default unless **Allow Administrator account lockout** (`pwdProperties` bit `8`, `DOMAIN_LOCKOUT_ADMINS`) is enabled.
- Setting **Account lockout duration** to `0` (stored in Active Directory as `-9223372036854775808`, `Int64.MinValue`) keeps locked accounts locked until an administrator manually unlocks them, which increases denial-of-service risk.

#### References

- [ASD/ACSC: Detecting and mitigating Active Directory compromises](https://www.cyber.gov.au/publication/detecting-and-mitigating-active-directory-compromises)

- [Microsoft: Lockout-Threshold attribute](https://learn.microsoft.com/windows/win32/adschema/a-lockoutthreshold)
- [Microsoft: Min-Pwd-Length attribute](https://learn.microsoft.com/windows/win32/adschema/a-minpwdlength)
- [Microsoft: Lockout-Duration attribute](https://learn.microsoft.com/windows/win32/adschema/a-lockoutduration)
- [Microsoft: Lock-Out-Observation-Window attribute](https://learn.microsoft.com/windows/win32/adschema/a-lockoutobservationwindow)
- [Microsoft: Domain-Password property set](https://learn.microsoft.com/windows/win32/adschema/r-domain-password)
- [Microsoft: Set-ADDefaultDomainPasswordPolicy](https://learn.microsoft.com/powershell/module/activedirectory/set-addefaultdomainpasswordpolicy)
- [Microsoft: Account lockout threshold](https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/account-lockout-threshold)
- [Microsoft: Minimum password length](https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/minimum-password-length)

<!--- Results --->

%TestResult%
