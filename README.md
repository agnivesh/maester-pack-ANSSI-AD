# maester-pack-ANSSI-AD

Maester Pack with Active Directory checks based on the ANSSI Active Directory security checklist.
It has 75 checks, one for each numbered checkpoint: 56 cover their checkpoint fully and 19 in part.

- `pack/` is the pack. Install it with `Install-MtPack agnivesh/maester-pack-ANSSI-AD/pack`.
- `unit/` holds the Pester unit tests. They sit outside `pack/` because a pack may contain only function definitions.
  Run them with `MAESTER_PSD1=<path to Maester.psd1> Invoke-Pester unit`.
- `TESTING.md` explains how to run the pack against a lab forest, and what each check must give on a
  default installation.
- `COVERAGE.csv` lists every ANSSI checkpoint, the pack test that implements it, and its coverage:
  Full, Partial or None, with what is missing. Maester reads one domain per run, so the coverage
  assumes the pack runs in every domain of the forest. `unit/Coverage.Tests.ps1` keeps the file in
  step with `pack/tests/`.

Status: early and not released. The checks have been tested on mocked data only.

The checks follow the ANSSI and CERT-FR checklist "Points de contrôle Active Directory" (CERTFR-2020-DUR-001). The pack is an
independent project and is not endorsed by ANSSI. Sources and licences: see `pack/NOTICE.md`.
