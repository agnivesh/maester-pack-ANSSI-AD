# Plan for the 46 checkpoints the pack does not test yet

`COVERAGE.csv` lists 47 ANSSI checkpoints with coverage None. One of them,
`vuln_sd_failed_sd_read_on_priv`, is a note on ANSSI's own collection run, not a directory
setting, and is not planned. This document plans the other 46.

## Where the code comes from

All 46 were written and unit tested once already, in the 75-check suite that was built inside
Maester before Maester's maintainer asked for a pack (branch `feat/ad-anssi-checks` of the
author's Maester fork, commit `d7d8f18fb`). They did not move into the pack because they call
code that a pack cannot call:

| Maester internal command | Checks that need it | What it does |
| --- | --- | --- |
| `New-MtAdProtocolConnection` | 36 | Opens an LDAP connection |
| `Get-MtLdapRangedValue` | 30 | Reads a long multi-valued attribute, such as `member`, in ranges |
| `Get-MtLdapObjectSecurity` | 17 | Reads `nTSecurityDescriptor` (owner and DACL) |
| `Get-MtLdapSecurityDescriptorAce` | 15 | Parses the security descriptor bytes |
| `Get-MtLdapRootDse` | 11 | Reads the naming contexts from the RootDSE |
| `Get-MtLdapCaCertificate`, `Get-MtLdapDnsZone`, `Get-MtLdapDisplaySpecifier`, `Get-MtLdapObjectOwner`, `Invoke-MtLdapSearch` | 1 to 2 each | Targeted reads |

On top of that sit 89 ANSSI helpers (about 5,000 lines) that the pack does not have yet. The
old suite has 123 unit test files for these checks and helpers. Ten checks need no internal
command at all: they read attributes that Maester's collector does not return, such as
`msDS-AllowedToDelegateTo`.

Exported Maester commands checked as shortcuts:

- `Get-MtADDomainState -Categories ServiceAccounts` lists the gMSAs: used by MP.ANSSI.048.
- `Get-MtADDacls` reads DACLs, but its parser uses .NET's Windows security classes, which throw
  "Windows Principal functionality is not supported on this platform" off Windows, and its object
  filter leaves out the objects the ACL checks need (KDS root keys, DPAPI secrets, schema
  objects). Not usable; the pack keeps the old suite's own byte-level parsers, which work on
  every platform.
- `Get-MtSession` returns a copy of the session for diagnostics. Using it to write a cache would
  rely on how the copy is made. Not usable.

## What the pack builds

The pack already reads the users itself (MP.ANSSI.031 and 061): same domain controller and TLS
mode as Maester's connection, no credential, as the identity that runs Maester, and a read that
fails is reported as "not assessed", never as a pass. Every read below follows the same rules.

1. **Directory reads** (wave 0). A generic paged search over the pack's existing connection:
   base, one-level or subtree scope, binary attributes as bytes, and ranged reads of long
   attributes. A RootDSE read for the configuration, schema and root naming contexts. The user
   search of 031/061 is rebuilt on it.
2. **Run-scoped cache** (wave 0). The privileged-account checks all need the members of every
   privileged group; reading them once per check would multiply the load on the domain
   controller. The pack keeps what it read in its own module scope and drops it when Maester's
   collected state changes, so nothing is kept from one run to the next. First task: confirm in
   Maester 3.0.0 that `Get-MtADDomainState` returns the same cached state within a run and a new
   one after `Connect-Maester` or `Clear-MtADCache`.
3. **Privileged accounts** (wave 3). ANSSI's list of privileged groups, resolved recursively
   through `member` (in ranges), primary groups and foreign security principals.
4. **Security descriptors** (wave 4). Owner and DACL read with the SD flags control, the six
   byte-level parsers, and the ACE evaluation of the old suite (trusted SIDs, dangerous rights,
   denies that cancel an allow).

## Waves

Each wave is one or more pull requests. Every check is ported the same way:

1. Read ANSSI's text for the checkpoint again; it decides, not the old code.
2. Port the old unit tests first and see them fail; adapt them to Maester 3.0.0's data shapes,
   since the old suite was written against a Maester build 1,010 commits older.
3. Port the check and its helpers under the pack's rules: fail closed, report disabled accounts
   where ANSSI does not exclude them, functions of complexity 8 or less and 100 lines or less,
   directory text escaped, a page that says what the test does not check.
4. Mutation check, `Test-MtPack` risk Low, PSScriptAnalyzer clean, the row in `COVERAGE.csv`.
5. Add the claims a lab run must prove to `TESTING.md`.

| Wave | Checks | Needs |
| --- | --- | --- |
| 0 | none | Generic search, ranged reads, RootDSE, run-scoped cache |
| 1 | 008 009 010 040 057 065 066 069 072 074 | Attributes Maester does not collect |
| 2 | 004 012 014 039 056 067 068 | Targeted reads: certificates, display specifiers, DNS zones, group members |
| 3 | 015 018 021 032 034 050 051 052 062 063 073 | Privileged accounts |
| 4 | 001 002 003 005 013 022-030 033 038 049 058 | Security descriptors (and privileged accounts) |

Waves 1 and 2 depend only on wave 0, so they can be reviewed early and give the lab run more to
prove. Wave 4 is the largest and depends on waves 0 and 3.

## Risks

- **Read access.** Some objects, such as DPAPI backup secrets and KDS root keys, are readable only
  by administrators. A check that cannot read them reports them as not assessed, and the result
  names the identity that read.
- **Load on large domains.** Recursive group resolution reads many groups; the cache and paging
  keep it to one pass per run.
- **Pack scan.** `Test-MtPack` must stay at risk Low: `System.DirectoryServices.Protocols` is not
  flagged, `Add-Type` and `Invoke-Expression` are, and neither is needed.
- **Real data.** None of the 46 has run against a real directory since the old suite's lab runs.
  Each wave adds its claims to the lab run.

## Every checkpoint

Helpers: ANSSI helpers of the old suite that the pack does not have yet (some are shared).

| # | ANSSI ID | Level | Wave | Helpers | Old function |
| --- | --- | --- | --- | --- | --- |
| 001 | `vuln_adcs_control` | 1 | 4 | 24 | Test-MtAnssiAdPkiAuthorityControl |
| 002 | `vuln_adcs_template_control` | 1/2 | 4 | 22 | Test-MtAnssiAdPkiTemplatePermission |
| 003 | `vuln_adcs_template_auth_enroll_with_name` | 1 | 4 | 30 | Test-MtAnssiAdPkiTemplateSuppliedSubject |
| 004 | `vuln_certificates_vuln` | 1/2/3 | 2 | 9 | Test-MtAnssiAdPkiWeakCertificate |
| 005 | `vuln_critical_objects` | 1 | 4 | 2 | Test-MtAnssiAdCriticalObjectAvailable |
| 008 | `vuln_delegation_a2d2` | 1 | 1 | 2 | Test-MtAnssiAdDelegationToPrivilegedService |
| 009 | `vuln_delegation_sourcedeleg` | 1 | 1 | 3 | Test-MtAnssiAdDcResourceDelegation |
| 010 | `vuln_delegation_t2a4d` | 1 | 1 | 2 | Test-MtAnssiAdDelegationProtocolTransition |
| 012 | `vuln_display_specifier` | 1 | 2 | 2 | Test-MtAnssiAdDisplaySpecifierScript |
| 013 | `vuln_dnsadmins` | 1 | 4 | 22 | Test-MtAnssiAdDnsAdminsGroup |
| 014 | `vuln_dnszone_bad_prop` | 1/3 | 2 | 4 | Test-MtAnssiAdDnsZoneInsecureUpdate |
| 015 | `vuln_dont_expire_priv` | 1 | 3 | 8 | Test-MtAnssiAdPrivilegedNeverExpiringPassword |
| 018 | `vuln_kerberos_properties_preauth_priv` | 1 | 3 | 8 | Test-MtAnssiAdPrivilegedKerberosPreauthDisabled |
| 021 | `vuln_password_change_priv` | 1 | 3 | 8 | Test-MtAnssiAdPrivilegedStalePassword |
| 022 | `vuln_permissions_adminsdholder` | 1/2 | 4 | 19 | Test-MtAnssiAdAdminSdHolderPermission |
| 023 | `vuln_permissions_dc` | 1/2 | 4 | 22 | Test-MtAnssiAdDcPermission |
| 024 | `vuln_permissions_dfsr_sysvol` | 1/2 | 4 | 20 | Test-MtAnssiAdDfsrSysvolPermission |
| 025 | `vuln_permissions_dpapi` | 1/2 | 4 | 19 | Test-MtAnssiAdDpapiBackupKeyPermission |
| 026 | `vuln_permissions_gmsa_keys` | 1/2 | 4 | 22 | Test-MtAnssiAdKdsRootKeyPermission |
| 027 | `vuln_permissions_naming_context` | 1/2 | 4 | 22 | Test-MtAnssiAdNamingContextPermission |
| 028 | `vuln_permissions_schema` | 1/2 | 4 | 23 | Test-MtAnssiAdSchemaPermission |
| 029 | `vuln_permissions_msdns` | 1 | 4 | 20 | Test-MtAnssiAdMicrosoftDnsPermission |
| 030 | `vuln_permissions_gpo_priv` | 1 | 4 | 24 | Test-MtAnssiAdPrivilegedGpoPermission |
| 032 | `vuln_privileged_members` | 1/2 | 3 | 9 | Test-MtAnssiAdPrivilegedMemberCount |
| 033 | `vuln_privileged_members_perm` | 1/2 | 4 | 19 | Test-MtAnssiAdPrivilegedMemberPermission |
| 034 | `vuln_spn_priv` | 1 | 3 | 8 | Test-MtAnssiAdPrivilegedServicePrincipalName |
| 038 | `vuln_adupdate_bad` | 2 | 4 | 4 | Test-MtAnssiAdDomainUpdateRevision |
| 039 | `vuln_compatible_2000_anonymous` | 2 | 2 | 1 | Test-MtAnssiAdPreWindows2000AnonymousAccess |
| 040 | `vuln_dc_crypto` | 2/3/4 | 1 | 2 | Test-MtAnssiAdDcEncryptionType |
| 049 | `vuln_permissions_gpo_container_priv` | 2 | 4 | 20 | Test-MtAnssiAdPrivilegedContainerPermission |
| 050 | `vuln_privileged_members_password` | 2 | 3 | 11 | Test-MtAnssiAdPrivilegedPasswordPolicy |
| 051 | `vuln_privileged_members_no_admincount` | 2 | 3 | 8 | Test-MtAnssiAdPrivilegedAdminCount |
| 052 | `vuln_rodc_priv_revealed` | 2 | 3 | 10 | Test-MtAnssiAdRodcRevealedPrivilegedAccount |
| 056 | `vuln_compatible_2000_not_default` | 3 | 2 | 1 | Test-MtAnssiAdPreWindows2000AdditionalMember |
| 057 | `vuln_kerberos_properties_encryption` | 3 | 1 | 2 | Test-MtAnssiAdServiceAccountEncryptionType |
| 058 | `vuln_owner` | 3 | 4 | 6 | Test-MtAnssiAdObjectOwner |
| 062 | `vuln_protected_users` | 3 | 3 | 9 | Test-MtAnssiAdPrivilegedProtectedUserMembership |
| 063 | `vuln_reversible_password_priv_uac` | 3 | 3 | 8 | Test-MtAnssiAdPrivilegedReversiblePassword |
| 065 | `vuln_rodc_never_reveal` | 3 | 1 | 3 | Test-MtAnssiAdRodcNeverRevealList |
| 066 | `vuln_rodc_reveal` | 3 | 1 | 3 | Test-MtAnssiAdRodcRevealList |
| 067 | `vuln_rodc_allowed_group` | 3 | 2 | 3 | Test-MtAnssiAdRodcAllowedGroupEmpty |
| 068 | `vuln_rodc_denied_group` | 3 | 2 | 4 | Test-MtAnssiAdRodcDeniedGroupMember |
| 069 | `vuln_rodc_orphan_krbtgt` | 3 | 1 | 1 | Test-MtAnssiAdRodcOrphanKrbtgt |
| 072 | `vuln_group_loop` | 4 | 1 | 3 | Test-MtAnssiAdGroupNestingLoop |
| 073 | `vuln_silo_priv` | 4 | 3 | 11 | Test-MtAnssiAdPrivilegedAuthenticationSilo |
| 074 | `vuln_smartcard_expire_passwords` | 4 | 1 | 0 | Test-MtAnssiAdDomainSmartCardPasswordExpiration |
