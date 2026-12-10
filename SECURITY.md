# Security policy

## Reporting a vulnerability

Report a vulnerability in this pack privately through GitHub:
<https://github.com/agnivesh/maester-pack-ANSSI-AD/security/advisories/new>.
Please do not open a public issue for it.

Useful details: the pack version, the Maester and PowerShell versions, the check ID, and what an
attacker could do. Leave out real tenant, domain or account data.

## Scope

In scope: code in `pack/` that runs when a check runs, and results that could mislead a reader
about the security of a directory (for example a check that passes on data it did not read).

Out of scope: vulnerabilities in Maester itself (report them to
<https://github.com/maester365/maester/security>) and in Active Directory.

## Supported versions

Only the latest release is supported.
