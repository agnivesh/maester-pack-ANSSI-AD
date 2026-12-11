# Changelog

Changes to the ANSSI Active Directory Maester Pack. Each release has a section named after its
version, which is the `Version` in `pack/maester-pack.json`.

## 0.1.0

First release (not published yet).

- 29 checks (`MP.ANSSI.<n>`) from the ANSSI and CERT-FR checklist "Points de contrôle Active
  Directory" (CERTFR-2020-DUR-001). `COVERAGE.csv` in the repository lists every checkpoint of
  the checklist and how far the pack covers it.
- The checks read the data that Maester's `Get-MtADDomainState` collects. MP.ANSSI.031 and 061
  also read the primary group of the user accounts, which Maester does not collect, with one
  read-only LDAP search: same domain controller and TLS mode as Maester's connection, no
  credential, as the identity that runs Maester. The result names that identity.
- A check never passes on data it could not read. It is skipped and says why, or, when it found a
  problem anyway, fails and gives the number of objects it could not assess.
- Disabled accounts are reported where ANSSI does not exclude them: MP.ANSSI.011, 019, 020, 041,
  043 and 044. MP.ANSSI.044 also reports computer accounts.
- MP.ANSSI.036 is assessed in the forest root domain only, which holds the trusts with other
  forests; in another domain it is skipped and names the root domain.
- A pack guide (prerequisites, connection and run steps) and a report menu with views of the
  results.
- Each test links to its documentation page in this repository.
- The checks have been tested on mocked data only; they have not yet been run against a real
  directory.
