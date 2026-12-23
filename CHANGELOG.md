# Changelog

All notable changes to the ANSSI Active Directory Maester Pack are documented in this file.
Each release section matches the `Version` field in `pack/maester-pack.json`.

## 0.1.1

### Fixed

- Promoted the nested `Copy-IndexEntry` helper in `pack/helpers/Privileged.ps1` to top-level `Get-MtAnssiAdIndexEntryCopy` to clear a `PossibleTenantWrite` (`Medium`) static-analysis false positive during `Install-MtPack` / `Test-MtPack`.
- Preserved `$null` pass-through and returned an uncached shallow copy for blank `DistinguishedName` index entries, with unit test coverage.

## 0.1.0

Initial release of the ANSSI Active Directory Maester Pack — 105 checks auditing Active Directory against the ANSSI/CERT-FR checklist (`CERTFR-2020-DUR-001`) alongside common AD and ADCS attack paths.

### Added

- **ANSSI Checkpoints (`MP.ANSSI.001`–`075`):** 75 checks covering privileged accounts and groups, critical ACLs and ownership, ADCS, DNS, domain controllers, RODCs, Kerberos and delegation, trusts, account hygiene, and domain/forest settings (61 full, 14 partial; see `COVERAGE.csv`).
- **ANSSI Warnings (`MP.ANSSI.076`–`090`):** 14 checks covering ANSSI warning items including built-in Administrator activity, privileged group hygiene, logon scripts, stale passwords, duplicate DNS partitions, replication rights, AdminSDHolder inheritance, and schema/SYSVOL risks (`088` not implemented).
- **Additional AD & ADCS attack paths (`MP.ANSSI.101`–`116`):** 16 checks beyond the ANSSI checklist, including dMSA permissions, ESC2/ESC3/ESC13 and v1 certificate templates, Shadow Credentials (`msDS-KeyCredentialLink`), LAPS confidentiality, `PASSWD_NOTREQD`, Entra Seamless SSO, `NOT_DELEGATED`, default domain password and lockout policy thresholds, and DCSync principals with SPNs.
- **Fail-closed evaluation:** 19 checks use Maester's AD snapshot and 86 run direct LDAP queries over Maester's target DC and TLS mode; detected read gaps skip or flag unassessed objects rather than returning a false pass (see `pack/METHODOLOGY.md`).
- **Pack integration & sample reports:** Maester pack manifest (`Risk: Low`), setup guide, report navigation views, documentation per check, and interactive sample HTML reports from the GOAD lab (`docs/sample-reports/`).
