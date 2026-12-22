Checks that the effective password policy (either a Fine-Grained Password Policy / PSO or the default domain password policy) for every privileged user account requires a minimum length of at least 8 characters and a maximum password age between 1 and 1,095 days (3 years).

#### Why this matters

Weak or non-expiring password policies on privileged accounts leave high-value credentials vulnerable to brute-force, password spraying, or prolonged reuse after compromise. Conversely, ANSSI notes that overly short password lifetimes encourage users to choose predictable, statistically weaker passwords.

#### Remediation

1. Create or update a **Fine-Grained Password Policy (PSO)** in Active Directory Administrative Center (**System > Password Settings Container**) or via PowerShell (`New-ADFineGrainedPasswordPolicy` / `Set-ADFineGrainedPasswordPolicy`) and link it to the privileged groups or users (the PSO with the lowest precedence number wins), or strengthen the default domain password policy.
2. Configure **Minimum password length** to at least `8` characters (higher is recommended) and **Maximum password age** to `1095` days (3 years) or less (and not `0` / never expires).

#### Scope and notes

- **Evaluation criteria:** Queries `msDS-ResultantPSO` in batches of 100 for all enabled and disabled privileged user accounts (computer accounts are excluded) and matches it against Maester's collected PSOs, falling back to the domain password policy when no PSO applies. Fails if minimum password length is `< 8`, maximum password age is `0` (never), or maximum password age is `> 1095` days. Does not check per-account `DONT_EXPIRE_PASSWORD` (`MP.ANSSI.015`) or actual password age (`MP.ANSSI.021`).
- **PSO readability proof and limit:** By default, only Domain Admins can read PSOs and `msDS-ResultantPSO`. Because Maester may use a separate credential, the pack verifies its own LDAP identity's read access by querying `(|(objectClass=msDS-PasswordSettingsContainer)(objectClass=msDS-PasswordSettings))` for `whenCreated` or `msDS-MinimumPasswordLength`. If that probe fails or returns objects without values, accounts without `msDS-ResultantPSO` are marked **not assessed** rather than judged by the domain policy. Note that even when the probe succeeds, an individual account whose `msDS-ResultantPSO` is unreadable to the scanning identity looks identical to having no resultant PSO and is judged by the domain password policy, so a passing result may rest on accounts judged by the domain policy.
- **Methodology and skip conditions:** Uses the privileged group resolution, read-only LDAP fallback, credential caveat, List Object mode, and child-domain/forest-root rules in [Methodology](../METHODOLOGY.md). Skips if Maester did not return PSOs, privileged accounts cannot be resolved, or an account's resultant PSO or policy values are missing.

#### References

- [ANSSI Active Directory checkpoints: Privileged group members with weak password policy](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_privileged_members_password)
- [Microsoft Learn: Fine-grained password policies](https://learn.microsoft.com/windows-server/identity/ad-ds/get-started/adac/fine-grained-password-policies)
- [Microsoft Learn: MS-ADTS, msDS-ResultantPSO](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/ad735d45-ba6a-42fc-a41c-e91ced8e72d9)

<!--- Results --->

%TestResult%
