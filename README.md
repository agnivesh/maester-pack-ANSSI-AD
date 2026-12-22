# ANSSI Active Directory for Maester

![ANSSI Active Directory pack banner](pack/assets/banner.png)

A [Maester pack](https://maester.dev/docs/packs) that audits an Active Directory domain with **105 checks**: all 75 numbered checkpoints of the ANSSI/CERT-FR hardening checklist, 14 points that ANSSI classifies as warnings, and 16 additional checks [beyond the checklist](#beyond-the-anssi-checklist) for high-impact AD attack paths. The baseline is ANSSI's [*Points de contrôle Active Directory*](https://cert.cyber.gouv.fr/uploads/ad_checklist.html) (`CERTFR-2020-DUR-001`).

For security auditors and AD administrators alike, the pack turns raw directory configuration into actionable findings: unauthorized control over privileged accounts and sensitive containers, risky Kerberos delegation, abusable ADCS certificate templates, weak encryption, and stale credentials. Every result integrates into your standard Maester report with triage context (affected accounts, templates, GPOs, logon/password dates, and linked containers)—ANSSI checklist and warning findings map to their ANSSI checkpoint or warning, while the 16 additional checks are tracked by their `MP.ANSSI.101`–`116` IDs.

- **Read-only and non-intrusive:** Inspects directory configuration without modifying any objects or attributes.
- **Independent project:** Not affiliated with or endorsed by ANSSI, CERT-FR, Maester, or Microsoft.

> [!WARNING]
> **Pre-release (`0.1.0`):** This pack passes unit tests against mocked data. Checks have been run on lab domains with Windows Server 2016 and 2019 domain controllers (including a child domain and two certification authorities), and `001`–`090` also on Windows Server 2022. Full lab validation in [`TESTING.md`](TESTING.md) gates the first official release, so treat current results as pre-release.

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
| `privileged-access` | 58 | Control over privileged accounts, groups, GPOs, `AdminSDHolder`, schema, naming contexts, PKI templates, DPAPI/KDS keys, and delegation targets |
| `infrastructure` | 14 | Domain controller configuration, OS currency, SYSVOL replication, DNS zone security, and DC/krbtgt/trust account hygiene |
| `access-control` | 12 | Delegation, primary-group manipulation, GPO linking, DNS, RODC password-replication ACLs, and anonymous/domain-join permissions |
| `identity-lifecycle` | 11 | Dormant, stale, and non-expiring accounts, password age, `adminCount` hygiene, and accounts without passwords |
| `authentication` | 10 | Kerberos encryption (DES/AES, pre-authentication), SPNs on privileged accounts, smart-card enforcement, Entra SSO, and reversible passwords |

Checks are also grouped by feature (`permissions`, `domain-controllers`, `account-security`, `certificate-services`, `trusts`, `dns`, and others), so you can target subsets using `-Feature`:

```powershell
Invoke-Maester -Pack ANSSI -SkipBuiltIn -Feature 'certificate-services'
```

---

## Beyond the ANSSI checklist

In addition to the ANSSI checklist, the pack includes 16 checks for well-known AD and ADCS attack paths that the checklist does not cover. They are numbered `MP.ANSSI.101`–`116`, carry no ANSSI level, and are excluded from `COVERAGE.csv`. A check is added only when the weakness provides a practical path to privilege escalation or persistence, can be detected from the directory alone, is documented by Microsoft, a national security agency, or the original researchers, and is not already covered by this pack or built-in Maester tests.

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

---

## How it works

- **Read-only LDAP fallback:** 19 checks use only the base snapshot collected by `Connect-Maester -Service ActiveDirectory`. The other 86 run read-only LDAP queries as the **current process identity** (credentials passed to `Connect-Maester` are not reused for these queries). **Domain Admins** covers most domain checks, while forest-wide KDS root-key checks (`MP.ANSSI.026`) also require **Enterprise Admins** or **Domain Admins** of the forest root domain; standard accounts still work safely.
- **Fail-closed on detected gaps:** Checks never pass on **detected** collection gaps. If required data cannot be read, the check skips and explains why; if it finds a confirmed issue despite partial read failures, it fails and reports how many objects or attributes could not be assessed. Silent visibility restrictions (such as containers lacking `List Contents` permission) can still leave objects unassessed even when a check passes.
- **ANSSI severity mapping:** ANSSI's four vulnerability levels map directly to Maester severities: **Level 1 (`Critical`)**, **Level 2 (`High`)**, **Level 3 (`Medium`)**, and **Level 4 (`Low`)**. When a checkpoint spans multiple levels, the highest severity applies. ANSSI also defines lower-risk **warnings** (`MP.ANSSI.076`–`090`), which map to `Medium` for ANSSI grades 1–2 and `Low` for grades 3–4.

For full details on LDAP collection, privileged group resolution, List Object mode (`dSHeuristics`), multi-domain forests, and Exchange shared-permissions findings, see [`pack/METHODOLOGY.md`](pack/METHODOLOGY.md).

---

## Coverage & multi-domain forests

Every ANSSI checkpoint is tracked in [`COVERAGE.csv`](COVERAGE.csv) and kept in sync with `pack/tests/` by `unit/Coverage.Tests.ps1`. Each check's result page documents its pass/fail criteria and remediation steps.

- **Checkpoints (61 Full / 14 Partial):** All 75 numbered checkpoints are implemented. One additional non-checkpoint row in the ANSSI reference (`vuln_sd_failed_sd_read_on_priv`, used by ANSSI to flag its own collection failures) is not planned.
- **Warnings (10 Full / 4 Partial):** `MP.ANSSI.076`–`090` cover 14 ANSSI warnings (`088` for default schema permissions is planned and not yet implemented; remaining ANSSI warnings are either covered by checkpoints or out of scope).
- **Beyond the checklist:** `MP.ANSSI.101`–`116` have no ANSSI level and are not counted in `COVERAGE.csv`.
- **Multi-domain forests:** Each run scans a single domain. In multi-domain forests, run the pack against every domain—including the forest root—and review the reports together.

Partial coverage reflects scope boundaries rather than reduced check depth (for example, forest-wide checkpoints such as `005`, `009`, `010`, `027`, `030`, `032`, `033`, `037`, `049`, and `053`, or scoped directory reads in `004`, `006`, `008`, `010`, and `014`). See [`pack/METHODOLOGY.md`](pack/METHODOLOGY.md) and [`TESTING.md`](TESTING.md) for details.

---

## Repository layout

| Path | Description |
| --- | --- |
| `pack/` | Distributable pack: `maester-pack.json`, `METHODOLOGY.md`, checks in `pack/tests/` (`Test.MP.ANSSI.<n>.ps1` + `.md`), helpers in `pack/helpers/`, banner, and `NOTICE.md` |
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
- Keep checks fail-closed, at cyclomatic complexity <= 8, and <= 100 lines per function.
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
