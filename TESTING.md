# Testing the ANSSI pack on a lab domain

Written 2026-12-09. Local only. This pack is NOT published and NOT ready for release: it is a first slice for a lab run.

## What is in the slice

`pack/` holds 29 checks (IDs `MP.ANSSI.006 007 011 016 017 019 020 031 035 036 037 041-048 053-055 059-061 064 070 071 075`).
They read the data that Maester's own `Get-MtADDomainState` returns. MP.ANSSI.031 and 061 also
read the users' primary group with one LDAP search of the pack's own, as the identity running
Maester (see "What the pack reads itself" in `pack/README.md`).
Left out on purpose: 10 checks that read attributes current core does not return (008 009 010 040 057 065 066 069 072 074) and 36
that need their own LDAP layer. `anssi-tools/pack/migrate_pack.py` (in the ANSSI repo, git-excluded) rebuilds this folder.

Already verified (no domain needed): `Test-MtPack ./pack` is valid, risk Low, 0 findings; the port's unit tests for these functions pass against
the pack's copies (mocked data only). NOT verified: any real directory. That is what the lab run is for.

## Lab requirements

- A test domain you can wipe. Never run BadBlood (or any populating tool) on a real domain.
- One Windows Server DC (evaluation edition is fine) and a runner with PowerShell 7.4 or later: the DC itself, a domain-joined machine, or
  this Linux box over LDAPS with Basic auth and the DC's CA trusted (see `maester-ad-cross-platform.md` in the ANSSI repo).
- Optional, for realistic data: BadBlood (github.com/davidprowe/BadBlood). For the CA-based checks later: the AD CS role.

## Run it

Maester must be the same build the pack was tested against: current `main` (`be5e35c8b`, 2026-12-09) or newer.

```powershell
git clone https://github.com/maester365/maester.git
git -C maester checkout be5e35c8b
Import-Module ./maester/powershell/Maester.psd1 -Force

# Domain-joined Windows runner (integrated sign-in):
Connect-Maester -Service ActiveDirectory
# Anything else: name the DC and pass a credential (Basic over LDAPS off Windows)
# Connect-Maester -Service ActiveDirectory -ActiveDirectoryServer dc01.lab.local -ActiveDirectoryCredential (Get-Credential) -ActiveDirectoryAuthMode Basic

Test-MtPack ./maester-anssi-pack/pack            # should say IsValid True, Risk Low
$results = Invoke-MtTest -Path ./maester-anssi-pack/pack
$results | Select-Object Id, Result, Title | Format-Table -AutoSize
$results | ConvertTo-Json -Depth 6 | Set-Content ./anssi-pack-run.json
```

Not verified: that `Connect-Maester -Service ActiveDirectory` works on your lab as written (the auth defaults on non-Windows are the open
Batch 8a topic), and the exact result fields printed by `Invoke-MtTest` on a connected run.

## What to look for

1. Every result is Passed, Failed, or Skipped with a reason. `NotRun` means the engine did not run the test (AD not connected).
2. A check that fails on a freshly built domain is expected for some (ANSSI findings are real weaknesses of default AD); a check that reports
   "None of the 0 accounts" or an error is a bug: tell me which ID.
3. Compare with the recorded GOAD verdicts only for identical objects (`anssi-tools/lab/results`), never for a BadBlood domain.
4. Please keep the JSON; it is the first real-data evidence for these 29 checks.
