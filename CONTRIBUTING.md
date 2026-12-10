# Contributing

Issues and pull requests are welcome. For a wrong result, use the "Wrong result" issue form and
include the check ID and what the directory really holds.

## Layout

- `pack/` is the pack that `Install-MtPack` installs: `maester-pack.json`, the checks in
  `pack/tests/` (`Test.MP.ANSSI.<n>.ps1` with a `.md` page each) and their helpers in
  `pack/helpers/`.
- `unit/` holds the Pester unit tests. They live outside `pack/` because every `.ps1` file in a
  pack may contain only function definitions.

## Rules for the checks

- A check follows the ANSSI and CERT-FR checklist "Points de contrôle Active Directory" and links
  to the checkpoint it implements. Rules come from that text and from Microsoft documentation,
  not from what one lab happens to contain.
- Fail closed. When data was not returned, the check skips and says why. When a value it needs is
  missing on some objects, it never passes: it fails if it found a real problem and says how many
  objects it could not assess, and otherwise it skips with that count.
- The pack can call only Maester's exported commands, such as `Get-MtADDomainState` and
  `Add-MtTestResultDetail`.
- PowerShell 7.4 or later. Each function stays at a cyclomatic complexity of 8 or less and at most
  100 lines; no line is longer than 100 characters.

## Before opening a pull request

Write the test first and check that it fails without your change. Then run:

```powershell
# The unit tests load the pack's helpers into this Maester module.
$env:MAESTER_PSD1 = (Get-Module -ListAvailable Maester | Select-Object -First 1).Path
Invoke-Pester -Path ./unit
Test-MtPack -Path ./pack   # must be valid, with risk Low
```

Use Conventional Commits (`fix(anssi): ...`) and add the change to `CHANGELOG.md` under the next
version.
