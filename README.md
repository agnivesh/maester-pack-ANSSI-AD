# maester-pack-ANSSI-AD

Maester Pack with Active Directory checks based on the ANSSI Active Directory security checklist.

- `pack/` is the pack. Install it with `Install-MtPack agnivesh/maester-pack-ANSSI-AD/pack`.
- `unit/` holds the Pester unit tests. They sit outside `pack/` because a pack may contain only function definitions.
  Run them with `MAESTER_PSD1=<path to Maester.psd1> Invoke-Pester unit`.
- `TESTING.md` explains how to run the pack against a lab domain.

Status: early and not released. The checks have been tested on mocked data only.
