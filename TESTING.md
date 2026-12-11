# Testing the pack on a lab domain

The 29 tests have passed unit tests on mocked data only. This lab run is the first time they read a
real directory. It must show that every test reaches a correct verdict on real data, and that the
pack's own LDAP read of the user accounts (used by MP.ANSSI.031 and 061) works as designed.

Use a test domain you can wipe. Never run a tool that fills a directory with test objects against
a real domain.

## What the run must prove

1. Every test runs on real data: each result is `Passed`, `Failed` or `Skipped` with a reason,
   and none is `Error` or `NotRun`.
2. The verdicts are right: the objects a `Failed` test lists really have the setting it reports.
   Spot-check them with the AD cmdlets.
3. The pack binds without a credential (Negotiate): in runs A and E, MP.ANSSI.031 and 061 say the
   user accounts "were read by the pack as" the identity running Maester.
4. LDAPS on port 636 works: in run B, the 031 and 061 results say "over Ldaps".
5. StartTLS on port 389 works: in run C, the 031 and 061 results say "over StartTls".
6. Paging reads every user: the number of user accounts in the 031 result equals the count from
   the setup step, with more than 1000 users.
7. A credential given to Maester is reported, not used: in run D, the 031 and 061 results say the
   pack "cannot use it" and name the identity it read as.
8. The certificate check follows Maester: in run F on Windows, the pack reads the users. On Linux
   the pack cannot skip the check, so it reports the users as not assessed, never as a pass.

## Lab requirements

- One domain controller running Windows Server (an evaluation edition is fine).
- A certificate on the domain controller, for LDAPS and StartTLS. The simplest way is an
  enterprise certification authority (the AD CS role), from which domain controllers enroll
  automatically.
- More than 1000 user accounts, so the LDAP search needs more than one page (it asks for 1000
  entries per page). A lab tool such as BadBlood creates them, or a loop of `New-ADUser`.
- A domain-joined Windows machine with PowerShell 7.4 or later, signed in with a domain account.
- Optional: a Linux machine with PowerShell 7.4 or later, for run E. It must trust the
  certification authority that issued the domain controller's certificate: an enterprise CA gives
  the domain controller a certificate, but Linux does not trust it until you add the CA
  certificate to the system store (on Debian or Ubuntu: copy it as a `.crt` file to
  `/usr/local/share/ca-certificates/` and run `sudo update-ca-certificates`).
- Optional: a child domain, to see MP.ANSSI.036 skip outside the forest root domain.

## Setup

On each runner, install the Maester version CI uses and get the pack at the commit you test:

```powershell
Install-Module -Name Maester -RequiredVersion 3.0.0 -Scope CurrentUser
git clone https://github.com/agnivesh/maester-pack-ANSSI-AD.git
git -C maester-pack-ANSSI-AD rev-parse HEAD   # note this commit for the report
Import-Module -Name Maester -RequiredVersion 3.0.0
Test-MtPack -Path ./maester-pack-ANSSI-AD/pack   # must be valid, with risk Low
```

On the domain controller, count the user accounts the LDAP search should return:

```powershell
$filter = '(&(objectCategory=person)(objectClass=user))'
(Get-ADObject -LDAPFilter $filter -ResultSetSize $null | Measure-Object).Count
```

## Runs

Each run connects Maester, runs the pack and saves the results. Start a new PowerShell session for
each run, so one connection does not carry into the next. Replace `dc01.lab.local` with the name
of your domain controller and `A` with the letter of the run.

```powershell
Import-Module -Name Maester -RequiredVersion 3.0.0
# Connect-Maester ... (the command of the run, below)
$results = Invoke-MtTest -Path ./maester-pack-ANSSI-AD/pack
$results | Select-Object Id, Result, Title | Format-Table -AutoSize
$results | Select-Object Id, Title, Result,
    @{ Name = 'Detail'; Expression = { $_.ResultDetail.TestResult } },
    @{ Name = 'SkippedReason'; Expression = { $_.ResultDetail.SkippedReason } } |
    ConvertTo-Json -Depth 4 | Set-Content -Path ./run-A.json
```

Runs A to D, on the domain-joined Windows machine:

```powershell
# A: integrated sign-in, TLS mode chosen by Maester
Connect-Maester -Service ActiveDirectory

# B: LDAPS on port 636
Connect-Maester -Service ActiveDirectory -ActiveDirectoryServer dc01.lab.local `
    -ActiveDirectoryTlsMode Ldaps

# C: StartTLS on port 389
Connect-Maester -Service ActiveDirectory -ActiveDirectoryServer dc01.lab.local `
    -ActiveDirectoryTlsMode StartTls

# D: a credential given to Maester
Connect-Maester -Service ActiveDirectory -ActiveDirectoryServer dc01.lab.local `
    -ActiveDirectoryCredential (Get-Credential)
```

Run E, on Linux, after `kinit user@LAB.LOCAL`:

```powershell
Connect-Maester -Service ActiveDirectory -ActiveDirectoryServer dc01.lab.local `
    -ActiveDirectoryCredential (Get-Credential) -ActiveDirectoryAuthMode Basic `
    -ActiveDirectoryTlsMode Ldaps
```

Run E needs the Kerberos ticket from `kinit`: the pack binds with no credential, so on Linux it
reads as the user of the default ticket. Without a ticket, 031 and 061 report the users as not
assessed, which is also a correct result.

Run F: repeat run B on Windows, then run E on Linux, with `-ActiveDirectorySkipCertificateCheck`
added, against a domain controller certificate the runner does not trust (on Linux, remove the CA
certificate from the store for this run). Save the two halves as `run-F-Windows.json` and
`run-F-Linux.json`. If Maester itself does not connect, note its error: the run then says nothing
about the pack.

## What to look for

- MP.ANSSI.031 and 061 end their result with a sentence about the user accounts: how many were
  read, as which identity, from which domain controller and over which TLS mode, or why they were
  not assessed. Check it against claims 3 to 8.
- MP.ANSSI.048 is skipped in every run: Maester does not return `objectClass` for computers, so
  the test cannot find the managed service accounts. That skip is expected.
- MP.ANSSI.036 is assessed only in the forest root domain. In a child domain it is skipped and
  names the forest root domain.
- A failure on a new domain can be right: ANSSI reports real weaknesses of a default
  configuration. A result that counts 0 objects where the domain has some, an `Error`, or a pass
  that the directory contradicts is a bug: note the test ID and the result text.

## What to send back

- The commit from the setup step, and the Maester version (`Get-Module Maester`).
- The operating system of the domain controller, and the user count from the setup step.
- The JSON file of each run, named after its letter (run F has two), and the list of runs you
  could not do.
