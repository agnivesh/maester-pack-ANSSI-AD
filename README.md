# ANSSI Active Directory for Maester

![ANSSI Active Directory pack banner](pack/assets/banner.png)

A [Maester pack](https://maester.dev/docs/packs) that audits an Active Directory domain with **100 checks**: all 75 checkpoints of the ANSSI/CERT-FR hardening checklist, 14 points that ANSSI lists as warnings, and 11 checks [beyond the checklist](#beyond-the-anssi-checklist). The checklist is [*Points de contrôle Active Directory*](https://cert.cyber.gouv.fr/uploads/ad_checklist.html) (`CERTFR-2020-DUR-001`).

The pack surfaces common attacker paths into a domain: unauthorized control over privileged accounts and permission-bearing objects, delegation to domain controllers, abusable certificate templates, and stale or weak passwords and Kerberos keys. Each finding integrates into your standard Maester report, mapped to its ANSSI checkpoint and enriched with triage context (affected accounts, templates, GPOs, last-logon dates, password ages, and linked containers).

- **Read-only & Low risk:** Inspects directory configuration without making any changes.
- **Independent project:** Not affiliated with or endorsed by ANSSI, CERT-FR, Maester, or Microsoft.

> [!WARNING]
> **Pre-release (`0.1.0`):** This pack passes unit tests against mocked data. The checks have run on lab domains with Windows Server 2016 and 2019 domain controllers, a child domain and two certification authorities among them, and `001` to `090` also on Windows Server 2022. The full lab validation in [`TESTING.md`](TESTING.md) gates the first official release, so treat current results as pre-release.

---

## Quick start

**Prerequisites:** PowerShell 7.4+ and Maester 3.0+.

Run the following from the root of a cloned copy of this repository:

```powershell
Install-Module -Name Maester -RequiredVersion 3.0.0 -Scope CurrentUser

# Review permissions requested by the pack and approve installation
Install-MtPack ./pack

Connect-Maester -Service ActiveDirectory
Invoke-Maester -Pack ANSSI -SkipBuiltIn
```

- **After `0.1.0` is released:** Install directly from GitHub with `Install-MtPack agnivesh/maester-pack-ANSSI-AD/pack`.
- **CI/CD pipelines:** Commit `maester-config.json` and `maester-packs.lock.json`, then run `Restore-MtPack` before `Invoke-Maester`.
- **More options:** See the [Maester Packs documentation](https://maester.dev/docs/packs).

---

## What it checks

| Maester tag | Checks | Scope |
| --- | ---: | --- |
| `privileged-access` | 39 | Control over privileged accounts, groups, GPOs, `AdminSDHolder`, schema, naming contexts, PKI templates, and delegation targets |
| `access-control` | 11 | Delegation, primary-group manipulation, GPO linking, DNS, and RODC password-replication ACLs |
| `infrastructure` | 10 | Domain controller configuration, exposure, and DC account password hygiene |
| `identity-lifecycle` | 10 | Dormant, stale, and non-expiring accounts, password age, and accounts without passwords |
| `authentication` | 5 | Kerberos encryption (DES-only, pre-authentication), SPNs on privileged accounts, smart-card enforcement, and reversible passwords |

Checks are also tagged by feature (`permissions`, `domain-controllers`, `account-security`, `certificate-services`, `trusts`, `dns`, and others), so you can target subsets using `-Tag`:

```powershell
Invoke-Maester -Pack ANSSI -SkipBuiltIn -Tag 'certificate-services'
```

---

## Beyond the ANSSI checklist

In addition to the ANSSI checklist, the pack has checks for known weaknesses that the checklist does not cover. They are numbered from `MP.ANSSI.101`, they have no ANSSI level, and `COVERAGE.csv` does not count them. A check is added only when the weakness gives a real path to more privileges or lasting access, the directory alone can show it, Microsoft, a national agency or the original researchers document it, and neither this pack nor Maester judges it already.

| ID | Check | Why it was added | Source |
| --- | --- | --- | --- |
| `MP.ANSSI.101` | Only privileged principals should be able to create or control a dMSA | Whoever can create a delegated managed service account in an organizational unit can make it take over the rights of any account on a domain controller without the update of August 2025 (with it, control over the account is needed too), and a help desk delegation to create all objects allows it. | [Akamai: BadSuccessor](https://www.akamai.com/blog/security-research/abusing-dmsa-for-privilege-escalation-in-active-directory) |
| `MP.ANSSI.102` | Constrained delegation should not name a service that no account holds | A delegation to a service name that nobody holds can be taken over by anyone who may write the name on any account, who then receives the delegated tickets. | [Elad Shamir: SPN-jacking](https://eladshamir.com/2022/02/10/SPN-jacking.html) |
| `MP.ANSSI.103` | Ordinary accounts should not be able to get group rights from a certificate | A certificate template can be tied to a group, so that anyone who logs on with its certificate gets the rights of that group without being a member, and anyone who may request such a certificate gets them. | [SpecterOps: ADCS ESC13 Abuse Technique](https://specterops.io/blog/2024/02/14/adcs-esc13-abuse-technique/) |
| `MP.ANSSI.104` | Ordinary accounts should not be able to get an any-purpose certificate | A certificate template with no limit on the use of its certificates lets anyone who may request one get a certificate that works for any purpose. | [SpecterOps: Certified Pre-Owned](https://specterops.io/blog/2021/06/17/certified-pre-owned/) |
| `MP.ANSSI.105` | Ordinary accounts should not be able to get an enrollment agent certificate | An enrollment agent certificate lets its holder request certificates in the name of other users. Where the CA does not restrict enrollment agents and a template allows it, that can be a logon certificate of an administrator. | [SpecterOps: Certified Pre-Owned](https://specterops.io/blog/2021/06/17/certified-pre-owned/) |
| `MP.ANSSI.106` | Enabled accounts should not be allowed to have no password | The PASSWD_NOTREQD flag lets an account have an empty password, whatever the password policy says. | [Microsoft: userAccountControl flags](https://learn.microsoft.com/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties) |
| `MP.ANSSI.107` | The account of Entra seamless single sign-on should be protected | The Kerberos key of the account AZUREADSSOACC$ lets its holder sign in as any synchronized user, so Microsoft asks for it to be changed at least every 30 days and for delegation to be off. | [Microsoft: Seamless SSO](https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-sso-how-it-works) |
| `MP.ANSSI.108` | Key credentials on privileged accounts should come from a known device | A value in msDS-KeyCredentialLink lets whoever holds its key sign in as the account and keeps working after a password change. | [SpecterOps: Shadow Credentials](https://medium.com/specter-ops-posts/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab) |
| `MP.ANSSI.109` | The LAPS password attributes should stay confidential | Without the confidential bit, anyone who can read a computer object can read its LAPS attributes: the local administrator password itself, or its encrypted form for the encrypted attributes. | [Microsoft: Windows LAPS schema](https://learn.microsoft.com/windows-server/identity/laps/laps-technical-reference) |
| `MP.ANSSI.110` | Ordinary accounts should not be able to name a version 1 certificate | Whoever may enroll in an old template such as Web Server gets a certificate in any name they choose, and on a certification authority without the update of November 2024 one that logs on as any user. | [Microsoft: CVE-2024-49019](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-49019) |
| `MP.ANSSI.111` | Anonymous users should not be able to read the domain | An entry for Anonymous Logon in the permissions of the domain lets somebody without an account list its users and its password policy, and the members of the group that ANSSI checks do not show it. | [SensePost: Guest vs Null session](https://sensepost.com/blog/2024/guest-vs-null-session-on-windows/) |
| `MP.ANSSI.113` | Privileged groups should exclude non-DC computers and broad groups | Adding non-DC computers or broad default groups such as Domain Computers or Authenticated Users to privileged groups exposes the domain to MachineAccountQuota abuse, endpoint compromise, and unintended privilege escalation. | [CISA/ACSC/NSA: Detecting and Mitigating Active Directory Compromises](https://www.cisa.gov/resources-tools/resources/detecting-and-mitigating-active-directory-compromises) |

---

## How it works

- **Read-only LDAP fallback:** The pack only reads directory data and never makes changes. When an attribute isn't provided by Maester, it queries Active Directory directly over LDAP as the identity running Maester. Results that read the directory name that identity, the domain controller, and the TLS mode used.
- **Fail-closed evaluation:** Checks never pass on missing data. If required data cannot be retrieved, the check skips and explains why. If only a subset of objects is unreadable, the check still fails on confirmed findings and reports how many objects could not be assessed.
- **ANSSI severity mapping:** Checkpoints map directly to Maester severities: Level 1 (`Critical`), Level 2 (`High`), Level 3 (`Medium`), and Level 4 (`Low`). When a checkpoint spans multiple levels, the highest severity applies. ANSSI also grades points that it lists as warnings, below vulnerabilities: checks `MP.ANSSI.076` to `MP.ANSSI.090` cover these and use `Medium` for grades 1 and 2, and `Low` for grades 3 and 4.

---

## Coverage & multi-domain forests

Every ANSSI checkpoint is tracked in [`COVERAGE.csv`](COVERAGE.csv) and kept in sync with `pack/tests/` by `unit/Coverage.Tests.ps1`. Each check's result page documents its pass/fail criteria and remediation steps in the terminology of the checklist.

- **Checkpoints, 61 Full / 14 Partial:** All 75 numbered checkpoints are implemented. One additional non-checkpoint row in the ANSSI reference (used by ANSSI to flag its own collection failures) is not planned.
- **Warnings, 10 Full / 4 Partial:** `MP.ANSSI.076` to `MP.ANSSI.090` cover 14 of the points that ANSSI lists as warnings, below vulnerabilities. ANSSI lists more of them: the others are covered by a checkpoint, or the pack does not check them. `088` (default permissions in the schema) is planned and not implemented yet.
- **Beyond the checklist:** `MP.ANSSI.101` to `MP.ANSSI.111` have no ANSSI level and are not counted here.
- **Multi-domain forests:** Each run scans a single domain. In multi-domain forests, run the pack against every domain, including the forest root, and review the reports together.

Partial coverage reflects scope boundaries rather than reduced check depth:

- **Forest-wide checkpoints (`005`, `009`, `010`, `027`, `030`, `032`, `033`, `037`, `049`, `053`):** Require running the pack across all domains to confirm forest-wide limits (for example, the privileged-account cap in `MP.ANSSI.032`).
- **Scoped directory reads:** `004` reads only `CN=Services`; `014` evaluates only the zone property specified by ANSSI; `006`, `008`, and `010` evaluate domain controllers in the scanned domain only.
- **Hidden objects:** Groups that conceal membership from all reads, or objects hidden from the scanning account, cannot be inspected. Affected checks flag this explicitly in their output (see [`TESTING.md`](TESTING.md)).

---

## Repository layout

| Path | Description |
| --- | --- |
| `pack/` | Distributable pack: `maester-pack.json`, checks in `pack/tests/` (`Test.MP.ANSSI.<n>.ps1` + `.md`), helpers in `pack/helpers/`, banner, and `NOTICE.md` |
| `unit/` | Pester unit tests (kept outside `pack/` because Maester packs may contain only function definitions) |
| `tools/` | `Invoke-PackAnalyzer.ps1` wrapper for PSScriptAnalyzer (used locally and in CI) |
| `COVERAGE.csv` | Checkpoint-by-checkpoint implementation status and partial-coverage notes |
| `TESTING.md` | Lab forest validation guide and expected baseline results on a default AD install |
| `CHANGELOG.md` | Version history and release notes |

---

## Development

Install the exact module versions pinned in `.github/workflows/test-pack.yml`, then run the test suite from the repository root:

```powershell
Install-Module -Name Maester -RequiredVersion 3.0.0 -Scope CurrentUser
Install-Module -Name Pester -RequiredVersion 6.3.0 -Scope CurrentUser -SkipPublisherCheck
Install-Module -Name PSScriptAnalyzer -RequiredVersion 1.25.0 -Scope CurrentUser

$env:MAESTER_PSD1 = (Get-Module -ListAvailable Maester | Where-Object Version -EQ '3.0.0').Path

Invoke-Pester -Path ./unit          # Unit tests (mocked data, no sign-in required)
Test-MtPack -Path ./pack            # Validate pack manifest and confirm Low risk rating
./tools/Invoke-PackAnalyzer.ps1     # Run PSScriptAnalyzer across pack/, unit/, and tools/
```

**Contribution standards** (full guidelines in [`CONTRIBUTING.md`](CONTRIBUTING.md)):
- Write a failing test first; base checks on the ANSSI checklist and Microsoft documentation rather than single-lab quirks.
- Keep checks fail-closed, at cyclomatic complexity ≤ 8, and ≤ 100 lines per function.
- Use [Conventional Commits](https://www.conventionalcommits.org/) (e.g., `fix(anssi): ...`).
- Run `prek install` to wire `Invoke-PackAnalyzer.ps1` as a pre-commit hook.

### Releases

Bump `Version` in `pack/maester-pack.json`, document the changes under that version in `CHANGELOG.md`, and merge to `main`. When the `PACK_RELEASES` repository variable is `true` and no release exists for that version yet, `.github/workflows/release.yml` tags `v<Version>` and publishes a GitHub Release using that changelog section.

---

## Links

- **ANSSI/CERT-FR checklist:** [CERTFR-2020-DUR-001](https://www.cert.ssi.gouv.fr/dur/CERTFR-2020-DUR-001)
- **Maester documentation:** [Maester Packs](https://maester.dev/docs/packs)
- **Licensing & notices:** MIT License ([`pack/maester-pack.json`](pack/maester-pack.json)) · Third-party notices ([`pack/NOTICE.md`](pack/NOTICE.md))
- **Support:** [Open an issue](https://github.com/agnivesh/maester-pack-ANSSI-AD/issues) · [Report a security vulnerability](https://github.com/agnivesh/maester-pack-ANSSI-AD/security/advisories/new)