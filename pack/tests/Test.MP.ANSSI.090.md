This test checks that no display specifier points to a script on the SYSVOL or NETLOGON share.

Display specifiers are forest-wide objects that add entries to the menus of the Active Directory consoles (`dsa.msc`). An entry can start a program or a script, by path, as the administrator who clicks it. ANSSI says that scripts referenced by display specifiers should be deleted when they are not strictly needed.

ANSSI lists this as a warning (point d'attention, grade 1), not as a vulnerability. The test has the Maester severity Medium. ANSSI-AD-012 is the related vulnerability: it fails for entries that run a program from an ordinary file server, and it only lists the entries on SYSVOL. This test fails for those entries.

#### Severity levels

| Condition | ANSSI level | Maester severity |
| --- | --- | --- |
| A menu entry runs a program from a share named SYSVOL or NETLOGON | 1 (warning) | Medium |

#### Remediation action

For each entry listed in the result, remove it from the display specifier if it is not needed. If it is needed, keep it, and make sure that only administrators can change the script, because it runs with the rights of each administrator who uses the menu. Then run the test again: it fails as long as one such entry exists, as ANSSI asks for a review of every one.

#### How the test works

The pack reads the display specifiers the same way as ANSSI-AD-012: one read-only LDAP search with the filter `(objectClass=*)` under `CN=DisplaySpecifiers` of the configuration partition, so that an object that hides its class is still returned, and it keeps the objects of the class `displaySpecifier`. It takes the static entries of `adminContextMenu` and `shellContextMenu` (`<order>,<menu text>,<command>`) and finds the network paths in each command with the same rules as ANSSI-AD-012 (UNC paths, `//server/share`, `file:` URLs, long UNC paths, paths in quotes or after an interpreter).

The test fails when a command points to a share named exactly SYSVOL or NETLOGON. The server does not matter: ANSSI does not limit the point to the domain controllers of the forest, and a SYSVOL share on any other server is no safer. Entries that run a COM component (`{class ID}`), a local program or a program on any other share are not this test's subject (ANSSI-AD-012 judges the shares).

Each path of a command is judged on its own, so a command with a path on SYSVOL and another path elsewhere fails. Only the share of a path counts, never a file name: `\\fs1\scripts\netlogon.vbs` is on the share `scripts`. A path whose share starts with SYSVOL or NETLOGON and a space or `&` (`\\dc1\SYSVOL tools\a.cmd`, `\\dc1\NETLOGON&&run.cmd`) may be another share, or SYSVOL with an argument or a second command. When no other path is clearly on SYSVOL, such an entry is counted as not assessed in the result, and the test is skipped when it finds nothing else.

The search uses the same domain controller and the same TLS mode as Maester's connection, and binds with no credential, as the identity that runs Maester. The result names that identity. When Maester was given a credential, the pack cannot use it: it reads as the identity that runs Maester, whose read access can differ, and the result says so.

A default Windows Server 2022 or 2025 forest should pass: its display specifiers hold COM entries and no script path. This is inferred and not yet confirmed in a lab.

The test does not pass on data it could not read. It is skipped, with the reason, when the connection details or the RootDSE are missing, the search fails, or it finds no display specifier (every forest holds them, so an empty answer points to missing read access). It is also skipped when it finds nothing else and:

- an object below `CN=DisplaySpecifiers` hides its class: it may be a display specifier, so it is counted as not assessed;
- List Object mode is on (third character of `dSHeuristics` is 1), where an object can be hidden from the identity without a trace, or Maester did not return the configuration, so the mode is unknown.

When the test finds an entry anyway, it fails and gives these counts in the result.

#### Related links

- [ANSSI Active Directory checkpoints: Display Specifiers on sysvol share](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#warning_display_specifier_sysvol)
- [Microsoft Learn: Display specifiers](https://learn.microsoft.com/windows/win32/ad/display-specifiers)
- [Microsoft Learn: Registering a static context menu item](https://learn.microsoft.com/windows/win32/ad/registering-a-static-context-menu-item)

<!--- Results --->

%TestResult%
