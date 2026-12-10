# Changelog

Changes to the ANSSI Active Directory Maester Pack. Each release has a section named after its
version, which is the `Version` in `pack/maester-pack.json`.

## 0.1.0

First release (not published yet).

- 29 checks (`MP.ANSSI.<n>`) from the ANSSI and CERT-FR checklist "Points de contrôle Active
  Directory" (CERTFR-2020-DUR-001). They read the data that Maester's `Get-MtADDomainState`
  collects and need no connection of their own.
- Each test links to its documentation page in this repository.
- The checks have been tested on mocked data only; they have not yet been run against a real
  directory.
