This test checks that no display specifier references a program or script on a `SYSVOL` or `NETLOGON` share.

#### Why this matters

Display specifiers add custom context-menu entries to Active Directory consoles (`dsa.msc`), executing the configured command in the context of the administrator who clicks it. Even when stored on `SYSVOL` or `NETLOGON`, ANSSI recommends reviewing and removing any scripts that are not strictly required so they do not become an overlooked persistence or privilege-escalation vector.

#### Remediation

For each listed entry on `adminContextMenu` or `shellContextMenu`:

1. Remove the entry from the `displaySpecifier` object under `CN=DisplaySpecifiers,CN=Configuration,...` if it is no longer needed.
2. If it must be kept, verify that only administrators can modify the target script in `SYSVOL` or `NETLOGON` (note that this check still fails while the entry exists).

#### Scope and notes

- **ANSSI classification:** Warning (grade 1), Maester severity **Medium**. Complements `MP.ANSSI.012` (which fails on ordinary file servers and only lists `SYSVOL`/`NETLOGON` entries).
- **Evaluated entries:** Scans every command path in static menu entries (`<order>,<menu text>,<command>`) and fails if any path points to an exact `SYSVOL` or `NETLOGON` share on any server. Entries with mixed paths (a `SYSVOL`/`NETLOGON` path alongside an ordinary share) remain in scope and fail; only entries loading COM components (`{CLSID}`), local paths, or other shares exclusively are excluded (ordinary file shares are judged by `MP.ANSSI.012`). Ambiguous share names starting with `SYSVOL` or `NETLOGON` followed by a space or `&` (e.g., `\\dc1\SYSVOL tools\a.cmd`) are counted as not assessed when no clear `SYSVOL`/`NETLOGON` path is present.
- **Lab baseline & fail-closed behavior:** A default Windows Server 2022 or 2025 forest should pass (inferred from defaults, not yet confirmed in a lab). Skips if RootDSE/display specifiers cannot be read, or if hidden-class objects, ambiguous paths, or List Object mode prevent a clean pass. See [Methodology](../METHODOLOGY.md) for LDAP fallback, credential caveat, and List Object mode details.

#### References

- [ANSSI Active Directory checkpoints: Display Specifiers on sysvol share](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#warning_display_specifier_sysvol)
- [Microsoft Learn: Display specifiers](https://learn.microsoft.com/windows/win32/ad/display-specifiers)
- [Microsoft Learn: Registering a static context menu item](https://learn.microsoft.com/windows/win32/ad/registering-a-static-context-menu-item)

<!--- Results --->

%TestResult%