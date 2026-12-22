This test checks that Active Directory administrative consoles are not configured via display specifiers to execute programs or scripts from ordinary file servers.

#### Why this matters

Display specifiers are forest-wide Configuration partition objects that customize Active Directory console menus (`dsa.msc`), including static right-click context menu entries. When a menu entry points to a script or executable on an ordinary file server, anyone with write access to that share can replace the file and achieve code execution in the security context of the administrator who clicks the entry.

#### Remediation

ANSSI recommends removing unnecessary scripts from display specifiers or moving required ones to the domain `SYSVOL` share.

1. For each finding with location **File server**, remove the entry from `adminContextMenu` or `shellContextMenu` on the listed `displaySpecifier` object under `CN=DisplaySpecifiers,CN=Configuration,...` if it is no longer needed.
2. If the script is still required, move it to `SYSVOL` (which restricts write access to administrators by default) and update the menu entry path.
3. Audit write permissions and file integrity on the legacy file share to verify the script was not tampered with.
4. Review any listed `SYSVOL` or `NETLOGON` entries as well (audited separately by `MP.ANSSI.090`).

#### Scope and notes

- **Evaluated entries:** Static entries (`<order>,<menu text>,<command>`) in `adminContextMenu` and `shellContextMenu` on `displaySpecifier` objects under `CN=DisplaySpecifiers`. Matches UNC paths (`\\server\share`, `//server/share`), `file:` URLs, and long UNC paths (`\\?\UNC\...`, `\\.\UNC\...`) anywhere in the command (including as interpreter arguments), and fails when any targets a share other than exact `SYSVOL` or `NETLOGON` on the scanned domain, the forest root domain, or a known domain controller. Share names may contain spaces and single quotes, and `&` or `&&` without a preceding space does not terminate a share name outside quotes (so `\\dc1\SYSVOL tools\run.cmd`, `pushd \\dc1\NETLOGON&&run.cmd`, and `'\\dc1\SYSVOL'` all fail as ordinary file shares).
- **Not checked:** COM component entries (`<order>,{CLSID}`), local paths, `http:`/`https:` URLs, device paths (`\\?\C:\`, `\\.\pipe`), `SYSVOL` shares on other forest domains referenced by domain name (reported as file servers), and actual NTFS/share write permissions.
- **Fail-closed behavior:** Uses the pack's read-only LDAP fallback; hidden-class objects under `CN=DisplaySpecifiers` are counted rather than judged. Skips if domain/DC data or display specifiers cannot be read, or if hidden-class objects or List Object mode prevent a clean pass—unless a file-server entry is found, in which case the test fails and reports the gap. See [Methodology](../METHODOLOGY.md) for LDAP fallback, credential caveat, and List Object mode details.

#### References

- [ANSSI Active Directory checkpoints: Dangerous Display Specifiers](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_display_specifier)
- [Microsoft Learn: Display specifiers](https://learn.microsoft.com/windows/win32/ad/display-specifiers)
- [Microsoft Learn: Registering a static context menu item](https://learn.microsoft.com/windows/win32/ad/registering-a-static-context-menu-item)
- [Microsoft Learn: MS-FSCC Share name](https://learn.microsoft.com/openspecs/windows_protocols/ms-fscc/dc9978d7-6299-4c5a-a22d-a039cdc716ea)

<!--- Results --->

%TestResult%