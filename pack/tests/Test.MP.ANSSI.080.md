Checks that no privileged user account has a logon script configured in its `scriptPath` attribute. ANSSI lists this checkpoint as a warning (grade 2).

#### Why this matters

Windows executes the script referenced by `scriptPath` every time the user signs in. If a privileged account has a `scriptPath` set, any principal who can modify that script or the network share hosting it can achieve code execution in the context of the privileged account at its next logon, leading to privilege escalation or domain compromise.

#### Remediation

1. Clear the `scriptPath` attribute on each reported privileged user account (in Active Directory Users and Computers under **Properties > Profile > Logon script**, or via `Set-ADUser -Identity <account> -Clear scriptPath`).
2. If a logon script is still needed, deploy it via a Group Policy Object (GPO) scoped to the specific administrative workstations the account signs in to, and audit write permissions on the script and its share.

#### Scope and notes

- **Account scope:** Evaluates enabled and disabled privileged user accounts (ANSSI does not exclude disabled accounts). Computer accounts are excluded because user logon scripts do not apply to them.
- **Unreadable vs. unset `scriptPath`:** Maester returns an empty `scriptPath` both when the attribute is unset and when the scanning identity lacks read permission; Active Directory allows Authenticated Users to read `scriptPath` by default (not yet confirmed in a lab). Users whose `scriptPath` property was not returned at all cannot be assessed (the check skips if no findings exist, or fails with the unassessed count).
- **Not checked:** Does not inspect the script contents, share/file permissions, or logon scripts configured via GPOs.
- **Privileged resolution and lab note:** Uses the privileged group resolution and read-only LDAP fallback in [Methodology](../METHODOLOGY.md) (forest-root `Enterprise Admins` are not checked from a child domain). Skips if privileged accounts cannot be listed, or when no logon-script finding exists and the list may be incomplete (a finding still fails the check). A default Windows Server 2022 or 2025 domain passes (inferred, not yet confirmed in a lab).

#### References

- [ANSSI Active Directory checkpoints: Logon scripts for privileged users](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#warning_logonscript_priv)
- [Microsoft Learn: Script-Path attribute](https://learn.microsoft.com/windows/win32/adschema/a-scriptpath)

<!--- Results --->

%TestResult%
