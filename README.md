# ANSSI Active Directory for Maester

![ANSSI Active Directory pack banner](pack/assets/banner.png)

This pack automates the 75 controls in the ANSSI/CERT-FR hardening checklist, [“Points de
contrôle Active Directory”](https://cert.cyber.gouv.fr/uploads/ad_checklist.html)
(CERTFR-2020-DUR-001), and gives you a security posture for your Active Directory in the
process. Instead of working through the checklist by hand, you run one assessment and get a
report that shows, checkpoint by checkpoint, where your directory stands.

Install it next to Maester and run it with your usual checks. Every finding lands in the same
Maester report, tied to the checkpoint it implements. The relevant accounts, templates or GPOs
are named in each finding, along with the last-logon dates, password ages, publishing CAs and
linked containers you need to start triage.

It concentrates on the places attackers go in Active Directory: who can change privileged
accounts and the objects that copy permissions onto them, who can delegate to a domain
controller, which templates let anyone request a logon certificate, and where passwords and
Kerberos keys have gone stale or weak. Sixty-one checkpoints are covered in full and fourteen
in part (see [Coverage](#coverage-and-limitations)).

The pack is **read-only** and rates **Low** risk: it reads the directory and reports; it changes
nothing. It is an independent project, not endorsed by ANSSI, CERT-FR, Maester or Microsoft.

## Quick start

Requires PowerShell 7.4 or later and Maester 3.0 or later.

```powershell
Install-Module -Name Maester -RequiredVersion 3.0.0 -Scope CurrentUser

# Install the pack (Maester shows what it can reach and asks you to approve it)
Install-MtPack agnivesh/maester-pack-ANSSI-AD/pack

# Connect to Active Directory, then run only this pack
Connect-Maester -Service ActiveDirectory
Invoke-Maester -Pack ANSSI -SkipBuiltIn
```

`Install-MtPack` installs the newest release that is past Maester’s
[72-hour cooldown](https://maester.dev/docs/packs/security#cooldown); in a pipeline, commit
`maester-config.json` and `maester-packs.lock.json` and run `Restore-MtPack` before the run.
See [Maester Packs](https://maester.dev/docs/packs) for the full install/run options.

> **Run it once per domain.** Maester reads one domain per run, and ANSSI counts some things
> forest-wide (for example the privileged-account limit in MP.ANSSI.032). In a multi-domain
> forest, run the pack against every domain and combine the results; each check’s page says
> exactly what its single-domain result does and does not establish.

### Running in a multi-domain forest

One Maester connection resolves one domain, so one run collects that domain’s users, computers
and groups. The pack therefore assesses a single domain per run, and checkpoints that ANSSI
defines forest-wide are covered only in part from inside one domain. `COVERAGE.csv` marks
these Partial and says what is missing.

The checks still account for the forest around the scanned domain where a single run allows
it. MP.ANSSI.032 scales its limit by the number of domains in the forest
(`max(50, 3 × domains)`), and several checks treat the forest root specially, for example the
Enterprise Admins and Schema Admins groups and the trustees of the forest root. Accounts and
groups from other domains that appear in a privileged group are reported as not assessed
rather than silently passed over, and a child-domain run says plainly that the forest root’s
Enterprise Admins were not checked there: run the pack against the root domain as well.

To cover a forest, run the pack once against each domain (against the forest root in
particular) and combine the reports. For MP.ANSSI.032, adding the per-domain distinct account
counts establishes the level 2 total; establishing level 1 additionally requires
deduplicating account names across all domains, which only the combined reports can show. A
future multi-domain mode would collect several domain states in one run and aggregate across
them; that is an architecture change, not a setting, and it is not planned for 0.1.0.

## What it checks

| Area (Maester tag) | Checks | Focus |
| --- | ---: | --- |
| `privileged-access` | 39 | Who controls privileged accounts, groups, GPOs, AdminSDHolder, schema, naming contexts, PKI templates and delegation targets |
| `access-control` | 11 | Delegation, primary-group manipulation, GPO linking, DNS and RODC password-replication ACLs |
| `infrastructure` | 10 | Domain-controller configuration, exposure and password hygiene of DC accounts |
| `identity-lifecycle` | 10 | Dormant, stale and never-expiring accounts, password age, accounts without passwords |
| `authentication` | 5 | Kerberos encryption (DES-only, pre-authentication), SPNs on privileged accounts, smart-card and reversible passwords |

Every check is also tagged with its feature (`permissions`, `domain-controllers`,
`account-security`, `certificate-services`, `trusts`, `dns`, …), so subsets can be run with
`-Tag`. [`COVERAGE.csv`](COVERAGE.csv) lists every ANSSI checkpoint, the pack test that
implements it, and its coverage (Full, Partial or None) with what is missing; each check’s
result page states its pass/fail rules and remediation in the same terms as the checklist.

Highlights include:

- **Permissions on the objects that matter** (022–030, 049, 058): AdminSDHolder, domain
  controllers, DFSR/SYSVOL, DPAPI backup keys, KDS root keys, naming-context roots, the schema,
  GPOs that apply to privileged accounts, and the right to link GPOs to them. Rights are judged
  in DACL order, including inherit-only ACEs propagated to descendant classes
  (MP.ANSSI.027’s DNS partitions included) and deny cancellation per reached class.
- **Resource-based constrained delegation** (009): the pack parses
  `msDS-AllowedToActOnBehalfOfOtherIdentity` security descriptors itself, including group-Deny
  uncertainty (reported as *not assessed* rather than allowed), and names the effective
  principals on privileged targets.
- **Privileged-account hygiene** (031–033, 037, 050, 051): modified primary groups, the
  privileged-account count limit (50, or 3 per forest domain), permissions on privileged
  members, dormancy, Protected Users and authentication policy silos.
- **Kerberos and password policy** (015–020, 034, 043): never-expiring and pre-authenticationless
  privileged accounts, stale DC/server/cluster passwords, DES-only accounts (users, computers
  and managed service accounts, identified by the pack’s own LDAP search where Maester’s
  collection cannot tell them apart), and the ANSSI SPN exception (PSO ≥32 chars, <3 years,
  password changed after the PSO, AES-only).

## How it works

- Maester collects the domain state (`Get-MtADDomainState`); where Maester does not collect an
  attribute (group `member`, user `primaryGroupID`, security descriptors, `msDS-ResultantPSO`,
  …), the pack reads it itself over LDAP **as the identity running Maester**, never with a
  credential Maester was given, and every result names that identity, the domain controller
  and the TLS mode used.
- **Fail closed.** When data was not returned, a check skips with the reason instead of passing.
  When only some objects could not be assessed, it still fails if it found a real problem and
  says how many objects it could not assess; otherwise it skips with that count.
- Severity follows ANSSI levels via `Get-MtAnssiAdSeverity` (1 = Critical … 4 = Low), including
  checks whose level depends on the finding (for example whether a certificate template is
  published by a CA). Five level 1 checks (006, 019, 020, 031, 037) were aligned to `Critical`
  in Wave 1 (#40); the declared attribute and the runtime severity therefore agree.

## Coverage and limitations

`COVERAGE.csv` is the source of truth, kept in step with `pack/tests/` by
`unit/Coverage.Tests.ps1`. Today: **61 Full, 14 Partial, 1 checkpoint not planned** (plus one
unnumbered row explaining that last item). The partials are mostly scope, not shallowness:

- Single-domain runs: forest-wide counts and other domains’ objects are out of scope
  (005, 009, 010, 027, 030, 032, 033, 037, 049, 053): run the pack in every domain.
- Narrower reads: 004 reads only `CN=Services`, 014 checks only the zone property ANSSI names,
  006/008/010 recognize DCs of the scanned domain only.
- A group that hides its `member`/`memberOf` in both reads, List Object mode hiding an object
  from the reader, and accounts that hide both class and primary group can go unnoticed; the
  affected checks say so in their results (see `TESTING.md`).

**Status: 0.1.0, not yet released.** All 75 checks are covered by Pester unit tests on mocked
data; none has yet run against a real forest. Lab validation against a wipeable multi-domain
forest is planned (#46, see `TESTING.md`) and gates the first release, so treat results as
pre-release until then.

## Repository layout

```
pack/        the pack: maester-pack.json, checks in pack/tests/ (Test.MP.ANSSI.<n>.ps1 + .md each),
             helpers in pack/helpers/, banner and NOTICE
unit/        Pester unit tests (outside pack/: a pack may contain only function definitions)
tools/       Invoke-PackAnalyzer.ps1 (PSScriptAnalyzer wrapper used by the hook and CI)
COVERAGE.csv checkpoint-by-checkpoint coverage
TESTING.md   how to run the pack on a lab forest and what a default install must give
CHANGELOG.md release notes
```

## Development

Install the versions CI uses (pinned in `.github/workflows/test-pack.yml`), then, from the
repo root:

```powershell
Install-Module -Name Maester -RequiredVersion 3.0.0 -Scope CurrentUser
Install-Module -Name Pester -RequiredVersion 6.3.0 -Scope CurrentUser -SkipPublisherCheck
Install-Module -Name PSScriptAnalyzer -RequiredVersion 1.25.0 -Scope CurrentUser

$env:MAESTER_PSD1 = (Get-Module -ListAvailable Maester | Where-Object Version -EQ '3.0.0').Path
Invoke-Pester -Path ./unit          # unit tests (mocked data, no sign-in)
Test-MtPack -Path ./pack            # must be valid, risk Low
./tools/Invoke-PackAnalyzer.ps1     # PSScriptAnalyzer on pack, unit and tools
```

Write the failing test first. Checks follow the checklist text and Microsoft documentation,
never a single lab’s behaviour, and fail closed. They stay at cyclomatic complexity ≤ 8 and ≤ 100 lines
per function, and use Conventional Commits (`fix(anssi): …`). `prek install` wires the analyzer
as a pre-commit hook. See `CONTRIBUTING.md` for the full rules.

### Releases

Raise `Version` in `pack/maester-pack.json` and add the change to `CHANGELOG.md` under that
version, then merge to `main`: `.github/workflows/release.yml` tags the commit `v<Version>` and
publishes the release with that changelog section as its notes (it runs only when the version
has no release yet). `Install-MtPack` installs the newest release past the 72-hour cooldown.

## Links

- ANSSI/CERT-FR checklist: https://www.cert.ssi.gouv.fr/dur/CERTFR-2020-DUR-001
- Maester Packs documentation: https://maester.dev/docs/packs
- Sources and licences: `pack/NOTICE.md` · Pack licence: MIT (`pack/maester-pack.json`)
- Issues: https://github.com/agnivesh/maester-pack-ANSSI-AD/issues ·
  Security: https://github.com/agnivesh/maester-pack-ANSSI-AD/security/advisories/new
