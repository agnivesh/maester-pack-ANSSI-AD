This test checks that `CN=AdminSDHolder,CN=System` has permission inheritance disabled (`SE_DACL_PROTECTED`, called `DACL_PROTECTED` by ANSSI).

#### Why this matters

`AdminSDHolder` is the security template that SDProp copies to all protected accounts and groups (`Domain Admins`, `Enterprise Admins`, `krbtgt`, etc.) every 60 minutes. If `SE_DACL_PROTECTED` (`0x1000`) is cleared on `AdminSDHolder`, it inherits ACL entries from `CN=System` and the domain root—allowing anyone who can modify permissions on those parent containers to propagate backdoor rights onto every protected Tier 0 object in the domain.

#### Remediation

1. Enable DACL protection on `CN=AdminSDHolder,CN=System,<domain>` using **ADSI Edit** (**Properties > Security > Advanced > Disable inheritance**), `ldp.exe` (as recommended by ANSSI), or PowerShell (`SetAccessRuleProtection($true, $true)`).
2. Re-run `MP.ANSSI.022` immediately afterward, because any previously inherited ACEs may have been copied as explicit ACEs onto `AdminSDHolder` and will need to be removed.

#### Scope and notes

- **Severity:** **Medium** (ANSSI warning / *point d'attention* grade 2, marked BETA). Does not alter the pass/fail verdict of any other test.
- **Evaluation details:** Inspects only the `SE_DACL_PROTECTED` (`0x1000`) control flag in `nTSecurityDescriptor` of `CN=AdminSDHolder,CN=System` in the target domain. Individual DACL entries on `AdminSDHolder` are audited by `MP.ANSSI.022`. A default Windows Server 2022 or 2025 domain should pass (inferred from MS-ADTS 6.1.1.5.1; not yet confirmed in a lab).
- **Not checked:** `AdminSDHolder` objects in other domains of the forest.
- **Skipped conditions:** Skips if connection details or RootDSE are missing, the search fails, `AdminSDHolder` is not found, or the security descriptor is missing, malformed, or lacks a DACL (which indicates missing `ReadDACL` access).
- **LDAP queries & credentials:** Uses the pack's read-only LDAP fallback as the current process identity; see [Methodology](../METHODOLOGY.md#read-only-ldap-fallback).

#### References

- [ANSSI Active Directory checkpoints: AdminSDHolder bad configuration](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#warning_sd_adminsdholder_protec)
- [Microsoft: Protecting objects from the effects of inherited rights](https://learn.microsoft.com/windows/win32/ad/protecting-objects-from-the-effects-of-inherited-rights)
- [Microsoft: MS-ADTS, AdminSDHolder Object](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/9909ca0d-caf4-44b3-b089-b25aae13e601)

<!--- Results --->

%TestResult%
