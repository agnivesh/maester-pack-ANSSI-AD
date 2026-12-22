# ANSSI Active Directory for Maester

![ANSSI Active Directory pack banner](pack/assets/banner.png)

[![Test pack](https://github.com/agnivesh/maester-pack-ANSSI-AD/actions/workflows/test-pack.yml/badge.svg)](https://github.com/agnivesh/maester-pack-ANSSI-AD/actions/workflows/test-pack.yml)
[![PSScriptAnalyzer](https://github.com/agnivesh/maester-pack-ANSSI-AD/actions/workflows/psscriptanalyzer.yml/badge.svg)](https://github.com/agnivesh/maester-pack-ANSSI-AD/actions/workflows/psscriptanalyzer.yml)
![Checks: 105](https://img.shields.io/badge/Checks-105-blue)
![PowerShell: 7.4+](https://img.shields.io/badge/PowerShell-7.4%2B-5391FE?logo=powershell&logoColor=white)
![Maester: 3.0+](https://img.shields.io/badge/Maester-3.0%2B-blue)
[![License: MIT](https://img.shields.io/badge/License-MIT-green)](pack/maester-pack.json)

A [Maester pack](https://maester.dev/docs/packs) that audits Active Directory domains against ANSSI/CERT-FR's [*Points de contrôle Active Directory*](https://cert.cyber.gouv.fr/uploads/ad_checklist.html) (`CERTFR-2020-DUR-001`) alongside high-impact AD and ADCS attack paths.

- **Agentless:** Audits Active Directory remotely over LDAP with no software installed on domain controllers.
- **105 checks:** 75 ANSSI checkpoints + 14 ANSSI warnings + 16 additional checks (`MP.ANSSI.101`–`116`).
- **Fail-closed on detected gaps:** Skips or flags incomplete reads rather than returning a false pass.
- **Native Maester reports:** Outputs directly into Maester HTML, Markdown, and JSON reports with triage context.

> [!NOTE]
> **Pre-release (`0.1.0`):** Passes unit tests against mocked data and has been run on lab domains with Windows Server 2016 and 2019 domain controllers (including a child domain and two certification authorities), with `001`–`090` also run on Windows Server 2022. Full lab validation in [`TESTING.md`](TESTING.md) gates the first official release.

---

## Quick start

**Prerequisites:** PowerShell 7.4+ and Maester 3.0+. Run from the root of a cloned copy of this repository:

```powershell
Install-Module -Name Maester -RequiredVersion 3.0.0 -Scope CurrentUser

# Review permissions requested by the pack and approve installation
Install-MtPack ./pack

Connect-Maester -Service ActiveDirectory
Invoke-Maester -Pack ANSSI -SkipBuiltIn
```

Target a single feature area with `-Feature` (such as `permissions`, `domain-controllers`, `account-security`, `certificate-services`, `trusts`, or `dns`):

```powershell
Invoke-Maester -Pack ANSSI -SkipBuiltIn -Feature 'certificate-services'
```

- **After `0.1.0` is released:** Install directly from GitHub with `Install-MtPack agnivesh/maester-pack-ANSSI-AD/pack`.
- **CI/CD pipelines:** Commit `maester-config.json` and `maester-packs.lock.json`, then run `Restore-MtPack` before `Invoke-Maester`.
- **More options:** See the [Maester Packs documentation](https://maester.dev/docs/packs).

### Permissions at a glance

19 checks use only the base snapshot from `Connect-Maester -Service ActiveDirectory`. The other 86 run direct LDAP queries as the **current process identity** (credentials passed to `Connect-Maester` are not reused for these queries).

| Identity | Coverage & behavior |
| --- | --- |
| **Standard domain user** | Runs safely; checks requiring privileged read access skip fail-closed if data is unreadable. |
| **Domain Admin (recommended)** | Covers domain-scoped checks, including privileged ACLs, deleted objects, GPOs, and ADCS templates. |
| **Enterprise Admin / Forest-root Domain Admin** | Required for forest-wide checks such as KDS root keys (`MP.ANSSI.026`). |

---

## Sample reports

Interactive Maester HTML reports generated from an elevated run against the [GOAD](https://github.com/Orange-Cyberdefense/GOAD) Active Directory lab:

| Domain | Passed | Failed | Skipped | Report |
| --- | ---: | ---: | ---: | --- |
| `sevenkingdoms.local` | 84 | 20 | 1 | [sevenkingdoms.local.html](docs/sample-reports/sevenkingdoms.local.html) |
| `north.sevenkingdoms.local` | 82 | 19 | 4 | [north.sevenkingdoms.local.html](docs/sample-reports/north.sevenkingdoms.local.html) |
| `essos.local` | 82 | 22 | 1 | [essos.local.html](docs/sample-reports/essos.local.html) |

> [!TIP]
> GitHub's file view displays raw HTML source—download the file and open it locally in a browser (or browse it live via GitHub Pages once enabled for `main` → `/docs`).

---

## What it checks (105 checks)

| Maester tag | Checks | Scope |
| --- | ---: | --- |
| `privileged-access` | 58 | Control over privileged accounts, groups, GPOs, `AdminSDHolder`, schema, naming contexts, PKI templates, DPAPI/KDS keys, and delegation targets |
| `infrastructure` | 14 | Domain controller configuration, OS currency, SYSVOL replication, DNS zone security, and DC/krbtgt/trust account hygiene |
| `access-control` | 12 | Delegation, primary-group manipulation, GPO linking, DNS, RODC password-replication ACLs, and anonymous/domain-join permissions |
| `identity-lifecycle` | 11 | Dormant, stale, and non-expiring accounts, password age, `adminCount` hygiene, and accounts without passwords |
| `authentication` | 10 | Kerberos encryption (DES/AES, pre-authentication), SPNs on privileged accounts, smart-card enforcement, Entra SSO, and reversible passwords |

### Beyond the ANSSI checklist (`MP.ANSSI.101`–`116`)

Sixteen additional checks cover practical, directory-detectable AD and ADCS attack paths outside the ANSSI checklist (excluded from `COVERAGE.csv`):

- **ADCS (`103`, `104`, `105`, `110`):** ESC2, ESC3, ESC13, and CVE-2024-49019 arbitrary subject names on version 1 templates.
- **Kerberos & Delegation (`101`, `102`, `108`, `112`, `115`, `116`):** *BadSuccessor* dMSA control, SPN-jacking, Shadow Credentials (`msDS-KeyCredentialLink` & ACL), `NOT_DELEGATED`, and Kerberoastable DCSync accounts.
- **Entra & LAPS (`107`, `109`):** `AZUREADSSOACC$` protection and Windows LAPS schema confidentiality bit.
- **Hygiene & Policy (`106`, `111`, `113`, `114`):** `PASSWD_NOTREQD`, anonymous LDAP domain read access, non-DC computers or broad groups in privileged groups, and default domain lockout/password length policy.

<details>
<summary>View all 16 additional checks (MP.ANSSI.101–116)</summary>

| ID | Check | Why it was added | Source |
| --- | --- | --- | --- |
| `MP.ANSSI.101` | Only privileged principals should be able to create or control a dMSA | *BadSuccessor*: Creating or controlling a delegated Managed Service Account (dMSA) in an OU lets an attacker impersonate any account on DCs without the August 2025 update (or with control over the target account after it), including via helpdesk "create all objects" delegations. | [Akamai: BadSuccessor](https://www.akamai.com/blog/security-research/abusing-dmsa-for-privilege-escalation-in-active-directory) |
| `MP.ANSSI.102` | Constrained delegation should not target unregistered SPNs (SPN-jacking) | *SPN-jacking*: If constrained delegation targets an SPN not registered on any account, anyone with permission to write `servicePrincipalName` on an account can claim that SPN and receive the delegated Kerberos tickets. | [Elad Shamir: SPN-jacking](https://eladshamir.com/2022/02/10/SPN-jacking.html) |
| `MP.ANSSI.103` | Non-privileged accounts should not gain group permissions from a certificate template (ESC13) | *ADCS ESC13*: A certificate template linked to an issuance policy OID that maps to an AD group grants any enrollee the privileges of that group upon authentication, even without direct group membership. | [SpecterOps: ADCS ESC13 Abuse Technique](https://specterops.io/blog/2024/02/14/adcs-esc13-abuse-technique/) |
| `MP.ANSSI.104` | Non-privileged accounts should not be able to enroll in any-purpose certificate templates (ESC2) | *ADCS ESC2*: A certificate template with the Any Purpose EKU (or no EKU) lets any enrollee obtain a certificate valid for client authentication, code signing, or enrollment agent use. | [SpecterOps: Certified Pre-Owned](https://specterops.io/blog/2021/06/17/certified-pre-owned/) |
| `MP.ANSSI.105` | Non-privileged accounts should not be able to enroll in enrollment agent templates (ESC3) | *ADCS ESC3*: An enrollment agent certificate allows its holder to request certificates on behalf of other users—including Domain Admins—when the CA and target template do not restrict enrollment agents. | [SpecterOps: Certified Pre-Owned](https://specterops.io/blog/2021/06/17/certified-pre-owned/) |
| `MP.ANSSI.106` | Enabled accounts should require a password (PASSWD_NOTREQD) | *PASSWD_NOTREQD*: Setting the `PASSWD_NOTREQD` flag in `userAccountControl` allows an enabled account to have an empty password, bypassing domain password policy requirements. | [Microsoft: userAccountControl flags](https://learn.microsoft.com/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties) |
| `MP.ANSSI.107` | The Entra Seamless SSO account (AZUREADSSOACC$) should be protected | *Entra Seamless SSO*: The `AZUREADSSOACC$` computer account's Kerberos key can be used to forge sign-in tokens for any synchronized user; Microsoft requires rotating its password at least every 30 days and keeping delegation disabled. | [Microsoft: Seamless SSO](https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-sso-how-it-works) |
| `MP.ANSSI.108` | Privileged account key credentials should come from known devices (Shadow Credentials) | *Shadow Credentials*: Writing a key to `msDS-KeyCredentialLink` lets an attacker authenticate as the account via PKINIT and retain access even after password resets. | [SpecterOps: Shadow Credentials](https://medium.com/specter-ops-posts/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab) |
| `MP.ANSSI.109` | LAPS password attributes should keep the confidentiality bit set | *Windows LAPS*: If the LAPS password attributes lack the confidential bit in the schema, ordinary readers with read access to computer objects can read clear-text LAPS attributes (`ms-Mcs-AdmPwd`, `msLAPS-Password`) as plaintext local administrator passwords, while encrypted LAPS attributes (`msLAPS-EncryptedPassword`) expose the encrypted ciphertext. | [Microsoft: Windows LAPS schema](https://learn.microsoft.com/windows-server/identity/laps/laps-technical-reference) |
| `MP.ANSSI.110` | Non-privileged accounts should not be able to specify arbitrary subjects in version 1 certificate templates | *CVE-2024-49019*: Enrolling in an older version 1 template (such as `Web Server`) lets an attacker specify an arbitrary subject name and, on CAs missing the November 2024 security update, authenticate as any user. | [Microsoft: CVE-2024-49019](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-49019) |
| `MP.ANSSI.111` | Anonymous users should not have read access to the domain | *Anonymous LDAP*: A broad `Anonymous Logon` grant on the domain object can allow unauthenticated callers to enumerate users and password policy (when domain controllers accept anonymous LDAP), even when `Pre-Windows 2000 Compatible Access` looks clean, while narrower grants expose only the permitted attributes or subtrees. | [SensePost: Guest vs Null session](https://sensepost.com/blog/2024/guest-vs-null-session-on-windows/) |
| `MP.ANSSI.112` | Privileged user accounts should be marked as sensitive and cannot be delegated | *NOT_DELEGATED*: Without `NOT_DELEGATED` (`0x100000`) in `userAccountControl`, authenticating to a service trusted for unconstrained delegation forwards the privileged user's TGT, allowing an attacker who compromises that host to impersonate the account. | [Microsoft: User-Account-Control](https://learn.microsoft.com/windows/win32/adschema/a-useraccountcontrol) |
| `MP.ANSSI.113` | Privileged groups should exclude non-DC computers and broad groups | Adding non-DC computers or broad default groups such as `Domain Computers` or `Authenticated Users` to privileged groups exposes the domain to `MachineAccountQuota` abuse, endpoint compromise, and unintended privilege escalation. | [CISA/ACSC/NSA: Detecting and Mitigating Active Directory Compromises](https://www.cisa.gov/resources-tools/resources/detecting-and-mitigating-active-directory-compromises) |
| `MP.ANSSI.114` | Default domain policy should enforce lockout threshold and password length | *Password spraying*: Windows defaults leave account lockout disabled (`0`) and minimum password length at `7`, allowing unlimited password spraying against domain accounts. | [Microsoft: Account lockout threshold](https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/account-lockout-threshold) |
| `MP.ANSSI.115` | Accounts with DCSync permissions should not have service principal names | *Kerberoasting + DCSync*: A user account with DCSync permissions and a `servicePrincipalName` can be Kerberoasted offline by any domain user and then used to replicate domain secrets via DCSync. | [Microsoft: DS-Replication-Get-Changes-All](https://learn.microsoft.com/windows/win32/adschema/r-ds-replication-get-changes-all) |
| `MP.ANSSI.116` | Only privileged principals should be able to write msDS-KeyCredentialLink | *Shadow Credentials ACL*: Write access to `msDS-KeyCredentialLink` lets an attacker plant a Shadow Credential on user or computer accounts and authenticate as them via Kerberos PKINIT, complementing `MP.ANSSI.108`. | [SpecterOps: Shadow Credentials](https://medium.com/specter-ops-posts/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab) |

</details>

---

## How it works & severity mapping

```mermaid
flowchart LR
    CM["Connect-Maester<br/>(19 snapshot checks)"] --> Eval["Fail-closed evaluation"]
    Proc["Current process identity"] --> LDAP["Direct LDAP<br/>(86 checks)"]
    LDAP --> Eval
    Eval --> Report["Maester report<br/>(HTML / Markdown / JSON)"]
```

Checks never pass on detected collection gaps: unreadable data causes a skip with context, while confirmed issues discovered despite partial read failures fail and report unassessed object counts. Silent visibility restrictions (such as containers lacking `List Contents`) can still leave objects unassessed.

| Source classification | Maester severity |
| --- | --- |
| ANSSI Level 1 | `Critical` |
| ANSSI Level 2 | `High` |
| ANSSI Level 3 | `Medium` |
| ANSSI Level 4 | `Low` |
| ANSSI Warnings (`076`–`090`) | `Medium` (grades 1–2) / `Low` (grades 3–4) |
| Additional checks (`101`–`116`) | Risk-based (`Medium`–`Critical`) |

When a checkpoint spans multiple ANSSI levels, the highest severity applies. For LDAP collection, privileged group resolution, List Object mode (`dSHeuristics`), and Exchange shared-permissions findings, see [`pack/METHODOLOGY.md`](pack/METHODOLOGY.md).

---

## Coverage & multi-domain forests

| Category | Count | Status |
| --- | --- | --- |
| **ANSSI Checkpoints** | 75 / 75 | 61 Full, 14 Partial (`vuln_sd_failed_sd_read_on_priv` not planned) |
| **ANSSI Warnings** | 14 | 10 Full, 4 Partial (`MP.ANSSI.076`–`090`; `088` planned) |
| **Beyond ANSSI** | 16 | `MP.ANSSI.101`–`116` (no ANSSI level; excluded from `COVERAGE.csv`) |

- **Multi-domain forests:** Each run scans a single domain. In multi-domain forests, run the pack against every domain—including the forest root—and review the reports together.
- **Partial coverage:** Reflects scope boundaries rather than reduced check depth. See [`COVERAGE.csv`](COVERAGE.csv), [`pack/METHODOLOGY.md`](pack/METHODOLOGY.md), and [`TESTING.md`](TESTING.md) for checkpoint-by-checkpoint notes and baseline lab results.

---

## Development, layout & support

Run the unit tests and linters from the repository root using the module versions pinned in `.github/workflows/test-pack.yml` (see [`CONTRIBUTING.md`](CONTRIBUTING.md) for full guidelines, `prek install`, and Conventional Commits):

```powershell
Invoke-Pester -Path ./unit          # Unit tests (mocked data, no sign-in required)
Test-MtPack -Path ./pack            # Validate pack manifest and confirm Low risk rating
./tools/Invoke-PackAnalyzer.ps1     # Run PSScriptAnalyzer across pack/, unit/, and tools/
```

<details>
<summary>Repository layout &amp; releases</summary>

| Path | Description |
| --- | --- |
| `pack/` | Distributable pack: `maester-pack.json`, `METHODOLOGY.md`, checks in `pack/tests/` (`Test.MP.ANSSI.<n>.ps1` + `.md`), helpers in `pack/helpers/`, banner, and `NOTICE.md` |
| `docs/sample-reports/` | Sample Maester HTML reports generated from the GOAD lab |
| `unit/` | Pester unit tests (kept outside `pack/` because Maester packs may contain only function definitions) |
| `tools/` | `Invoke-PackAnalyzer.ps1` wrapper for PSScriptAnalyzer (used locally and in CI) |
| `COVERAGE.csv` | Checkpoint-by-checkpoint implementation status and partial-coverage notes |
| `TESTING.md` | Lab forest validation guide and expected baseline results on a default AD install |
| `CHANGELOG.md` | Version history and release notes |

**Releases:** Bump `Version` in `pack/maester-pack.json`, document changes in `CHANGELOG.md`, and merge to `main`. When the `PACK_RELEASES` repository variable is `true` and no release exists for that version yet, `.github/workflows/release.yml` tags `v<Version>` and publishes a GitHub Release using that changelog section.

</details>

### License, disclaimer & support

- **Licensing & notices:** MIT License ([`pack/maester-pack.json`](pack/maester-pack.json)) · Third-party notices ([`pack/NOTICE.md`](pack/NOTICE.md))
- **Non-affiliation:** Independent project; not affiliated with or endorsed by ANSSI, CERT-FR, Maester, or Microsoft.
- **Authorized use:** Run only against Active Directory environments you are authorized to audit.
- **References & support:** [ANSSI CERTFR-2020-DUR-001](https://www.cert.ssi.gouv.fr/dur/CERTFR-2020-DUR-001) · [Maester Packs](https://maester.dev/docs/packs) · [Open an issue](https://github.com/agnivesh/maester-pack-ANSSI-AD/issues) · [Report a security vulnerability](https://github.com/agnivesh/maester-pack-ANSSI-AD/security/advisories/new)
