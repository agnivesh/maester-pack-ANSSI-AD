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

Install the Maester, Pester and PSScriptAnalyzer versions that CI uses, once. They are set in
`.github/workflows/test-pack.yml` and `.github/workflows/psscriptanalyzer.yml`:

```powershell
Install-Module -Name Maester -RequiredVersion 3.0.0 -Scope CurrentUser
Install-Module -Name Pester -RequiredVersion 6.3.0 -Scope CurrentUser -SkipPublisherCheck
Install-Module -Name PSScriptAnalyzer -RequiredVersion 1.25.0 -Scope CurrentUser
```

To analyze the PowerShell files you change on every commit, install the hook with
[prek](https://github.com/j178/prek) (or pre-commit): `prek install`.

Write the test first and check that it fails without your change. Then run:

```powershell
Import-Module -Name Pester -RequiredVersion 6.3.0
# The unit tests load the pack's helpers into this Maester module.
$env:MAESTER_PSD1 = (Get-Module -ListAvailable Maester | Where-Object Version -EQ '3.0.0').Path
Invoke-Pester -Path ./unit
Import-Module -Name Maester -RequiredVersion 3.0.0
Test-MtPack -Path ./pack   # must be valid, with risk Low
./tools/Invoke-PackAnalyzer.ps1   # PSScriptAnalyzer on pack, unit and tools: no findings
```

Use Conventional Commits (`fix(anssi): ...`) and add the change to `CHANGELOG.md` under the next
version.
