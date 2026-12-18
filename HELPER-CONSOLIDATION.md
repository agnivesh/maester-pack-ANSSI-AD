# Helper consolidation map (#47)

`pack/helpers/` held 392 single-function files when this map was drawn up (386 on 2026-12-16
before slices 2 and 3; see the notes under each slice) (the issue text
says 346; the count has grown since). Every file was verified with the PowerShell parser:
each contains exactly one top-level `function` definition and no other top-level
statements, so files can be concatenated without changing dot-sourcing behaviour.

Both loaders dot-source every `pack/helpers/*.ps1` (`unit/Initialize-AnssiPackTest.ps1`
and the installed pack), so consolidating files needs no caller or mock changes. One
exception: a few unit tests import a single helper file directly by path
(`Import-AnssiPackFile -Path .../pack/helpers/<file>.ps1`, for example
`unit/Format-MtAnssiAdSourceGap.Tests.ps1`), so before deleting files in a later slice,
find those direct-path imports and point them at the consolidated file. For the LDAP slice
below no such import existed, which the per-slice verification confirmed.
The target files are listed in priority order. Assignment is by first matching
rule in the table order: presentation verbs (`Format-*`, `Convert*`, `Write-*`) win over
subject keywords, so e.g. `Format-MtAnssiAdCaHostGap` lands in `Formatting.ps1`, not `Pki.ps1`.
Consolidate one target per PR, keeping every function byte-for-byte, updating any
direct-path imports found, and re-run the full Pester suite, `Test-MtPack` and
PSScriptAnalyzer after each step (see `TESTING.md`).

| Target file | Helpers | Rule |
|---|---|---|
| `Ldap.ps1` | 13 | explicit LDAP transport/search core (see below) |
| `DnReference.ps1` | 4 | extended-DN request/response and DN-reference resolution |
| `Formatting.ps1` | 43 | `Format-*` presenters and `*Note` text producers |
| `Conversion.ps1` | 20 | remaining `ConvertTo-*` / `ConvertFrom-*` value converters |
| `Verdicts.ps1` | 14 | `Write-*` verdict emitters, severity and verdict-gap helpers |
| `Rodc.ps1` | 12 | names containing `Rodc` |
| `Pki.ps1` | 30 | CA, certificate, enrolment, RSA/public-key, template and signature helpers |
| `Dns.ps1` | 11 | names containing `Dns` |
| `Privileged.ps1` | 20 | names containing `Privileged` |
| `SecurityDescriptor.ps1` | 19 | security descriptors, ACE rules/controls and DACL helpers |
| `Sid.ps1` | 17 | names containing `Sid` (history, resolution, risk) |
| `Trust.ps1` | 4 | names containing `Trust` |
| `DomainController.ps1` | 16 | domain controllers, DC crypto/delegation and DS heuristics |
| `SysvolGpo.ps1` | 14 | SYSVOL, DFSR, GPO/group-policy and UNC location helpers |
| `GroupMembership.ps1` | 44 | group, group-member, nested-group, primary-group and traversal helpers |
| `Delegation.ps1` | 3 | remaining delegation helpers after verb/subject groups above |
| `Spn.ps1` | 5 | names containing `Spn` |
| `Silo.ps1` | 4 | names containing `Silo` |
| `PasswordAndUac.ps1` | 12 | password policy, UAC, pre-authentication, DES keys, PSO and encryption helpers |
| `PermissionContext.ps1` | 21 | permission, deny, owner, trustee, reveal and supplied-subject context |
| `ForestScope.ps1` | 12 | forest root, naming context, scanned domain, server and root-scope helpers |
| `AccountClassification.ps1` | 14 | account/computer type, managed-service-account and dormancy classification |
| `ObjectClass.ps1` | 8 | object-class and display-specifier helpers |
| `DirectoryRead.ps1` | 9 | remaining `Read-*` / `Search-*` wrappers plus read context and current identity |
| `Selection.ps1` | 3 | remaining `Select-*` helpers |
| `DnAndNames.ps1` | 13 | DN/RDN parsing, directory entries/index and name helpers |
| `Completeness.ps1` | 13 | unread/unseen/uncollected/missing-data and empty-result helpers |
| **Total** | **398** | |

The counts are those after the slices from #85 to #89. The helpers of `SysvolGpo.ps1` and
`Completeness.ps1` are still single-function files: no issue covers them yet. `Krbtgt.ps1` was
dropped from the map: its one helper is in `Rodc.ps1`, next to its callers.

## First slice: `Ldap.ps1` (this PR)

The LDAP transport/search core is a closed cluster: its internal calls stay inside the
group (`Search-MtAnssiAdLdap` -> open/search-request/send/entry-conversion;
`ConvertFrom-MtAnssiAdLdapEntry` -> ranged values -> range selection). The 12 files are
merged into `pack/helpers/Ldap.ps1` in dependency-friendly definition order:

1. `Get-MtAnssiAdLdapEndpoint`
2. `Open-MtAnssiAdLdapConnection`
3. `Send-MtAnssiAdLdapRequest`
4. `Get-MtAnssiAdSearchRequest`
5. `ConvertTo-MtAnssiAdLdapFilterValue`
6. `ConvertTo-MtAnssiAdSidFilter`
7. `Select-MtAnssiAdLdapRange`
8. `Get-MtAnssiAdNextRangeStart`
9. `Get-MtAnssiAdLdapRangedValue`
10. `ConvertFrom-MtAnssiAdLdapEntry`
11. `Search-MtAnssiAdLdap`
12. `Search-MtAnssiAdLdapByDn`

Load time, dot-sourcing every helper in a fresh `pwsh` process, interleaved A/B runs
(n = 5 each): before (392 files) median 1764 ms; after (381 files) median 1774 ms — no
measurable change within run-to-run noise (±30% on this machine), so this slice shows no
measurable improvement and does not meet an improvement criterion on its own. Removing 11
file opens out of 392 with identical token volume cannot move the total; the benefit is
judged cumulatively over all slices, each slice records its numbers here the same way, and
consolidation stops if the later slices show no gain either.

Not in this slice: the extended-DN cluster (`DnReference.ps1` above, 4 helpers),
`Get-MtAnssiAdReadContext` / `Read-MtAnssiAdObject` (higher-level read wrappers,
`DirectoryRead.ps1`), and the LDAP-user helpers (`Search-MtAnssiAdLdapUser`,
`ConvertTo-MtAnssiAdLdapUser`, `DirectoryRead.ps1` / `Conversion.ps1`).

Small targets (`Krbtgt.ps1`, `Delegation.ps1`, `Silo.ps1`, `Spn.ps1`, `DnReference.ps1`)
stay separate while they are cohesive; fold them into a neighbour instead if, at their
turn, a separate file is not worth it.

## Second slice: Formatting.ps1

43 helpers (37 `Format-*` files and 6 `*Note` producers) are merged verbatim into
`pack/helpers/Formatting.ps1`; the PowerShell AST text of every function is identical to its
original. `unit/Format-MtAnssiAdSourceGap.Tests.ps1` now imports `Formatting.ps1`.
`pack/helpers/` holds 344 files (386 before: the 381 left by the first slice plus five
single-function files added since by #44, #45 and later fixes; counted with `ls`, so the map's
392 total is out of date).

Load time, dot-sourcing every helper in a fresh `pwsh`, interleaved before/after runs (n = 7
each): before (386 files) median 3858 ms; after (344 files) median 3945 ms. There is no
measurable change within run-to-run noise (runs ranged 3642-5013 ms), as in the first slice.

## Third slice: GroupMembership.ps1

43 group, member, nested-group and primary-group helpers are merged verbatim into
`pack/helpers/GroupMembership.ps1`; the PowerShell AST text of every function is identical to its
original. Presentation verbs (`Format-*`, `Convert*`, `Write-*`) and names with `Privileged`,
`Dns`, `Sysvol`, `Rodc`, `Sid` or `Note` were left to their own groups, as the assignment rules
require. No unit test imports a group helper by path.

Load time, dot-sourcing every helper in a fresh `pwsh`, interleaved before/after runs (n = 7
each, `main` without this slice against this branch): before (386 files) median 3737 ms; after
(344 files) median 4208 ms. The after runs include two outliers (5629 and 5711 ms), so this is
noise rather than a slowdown: slice 3, like slice 2, shows no measurable load-time gain. The stop rule
above applies, so decide whether to continue before starting the remaining slices.

## Slice for #85: Pki.ps1, PasswordAndUac.ps1, Spn.ps1

30 helpers are merged verbatim into `pack/helpers/Pki.ps1`, 12 into
`pack/helpers/PasswordAndUac.ps1` and 5 into `pack/helpers/Spn.ps1`; the PowerShell AST text of
every function is identical to its original (398 functions before and after,
0 different). The issue estimated 28, 8 and 5 helpers; the assignment gives 30, 12 and 5
because helpers were added since the issue was written and the assignment rules were re-applied.
No assignment departs from the table. `Spn.ps1` was listed earlier among the small targets that
stay separate while cohesive; it is a new file of its own here. No unit test imports any of the
deleted files by path.

A byte-order mark at the start of two of the source files was dropped.
It marks the encoding of a file and is not part of the function; in the middle of a file it would
hide the function after it.

Load time was measured once for all the slices from #85 to #89, because single slices showed only
noise: every helper dot-sourced in a fresh `pwsh`, layouts in rotating order, n = 9 each. The 302
files that `main` holds after the second and third slice: median 3128 ms (2695-3626). The same 398
functions in 26 files: median 2698 ms (2482-3120). The 26 files are a trial grouping by name, not
the final one, and the ranges overlap, so read it as a small gain at most. The maintainer waived the
stop rule above for these slices: their purpose is easier navigation, not load time.

## Slice for #87: SecurityDescriptor.ps1, AccountClassification.ps1, DomainController.ps1

49 helpers are merged verbatim into three files: 19 in `pack/helpers/SecurityDescriptor.ps1`,
14 in `pack/helpers/AccountClassification.ps1` and 16 in `pack/helpers/DomainController.ps1`.
The PowerShell AST text of every function is identical to its original.

The issue text gives 16 + 16 + 15 helpers; the assignment gives 19 + 14 + 16, so the per-target
counts differ from the issue. `SecurityDescriptor.ps1` also takes the ACE-rule helpers
`Get-MtAnssiAdAttributeSet`, `PropertySetGuid`, `ObjectRule`, `RuleTargetGuid` and `WriteRoot`;
`DomainController.ps1` takes `OperatingSystemSupport`, which the obsolete-DC helper uses.
`Test-MtAnssiAdSecurityGroupCandidate` was added after the map was drawn. It goes into
`GroupMembership.ps1`, as the rules say, next to its only caller.

A byte-order mark at the start of one of the source files was dropped.
It marks the encoding of a file and is not part of the function; in the middle of a file it would
hide the function after it.

Load time: measured together with the slice for #85, see there.

## Slice for #88: ForestScope, Verdicts, DnAndNames, Rodc

51 helpers are merged verbatim into four files in `pack/helpers/`: `ForestScope.ps1` (12),
`Verdicts.ps1` (14), `DnAndNames.ps1` (13) and `Rodc.ps1` (12). The PowerShell AST text of every
function is identical to its original. The counts differ from the issue text (15+14+12+11) because
they were re-derived from the assignment rules against the files present now.

`Krbtgt.ps1` is not created. Its only callers are two RODC helpers, `Get-MtAnssiAdRodcKrbtgt` and
`Read-MtAnssiAdRodcKrbtgt`, so `Get-MtAnssiAdKrbtgtLink` goes into `Rodc.ps1`. The help example of
`tools/Invoke-PackAnalyzer.ps1` now names `ForestScope.ps1`, where `Get-MtAnssiAdServer` moved.
No unit test imports one of these helpers by path.

Load time: measured together with the slice for #85, see there.

## Slice for #86: PermissionContext.ps1, Privileged.ps1, Sid.ps1

58 helpers are merged verbatim into three files: 21 into `pack/helpers/PermissionContext.ps1`, 20
into `pack/helpers/Privileged.ps1` and 17 into `pack/helpers/Sid.ps1`. The PowerShell AST text of
every function is identical to its original (398 functions compared, 0 different).

The assignment gives 21, 20 and 17, not the 22, 17 and 17 of the issue text. `Privileged.ps1`
includes `Add-MtAnssiAdBuiltInAdministrator` and `Get-MtAnssiAdWalkRoot` because they serve the
list of privileged accounts. The two deep-copy helpers from #44 moved unchanged:
`Copy-MtAnssiAdPermissionContext` into `PermissionContext.ps1` and `Copy-MtAnssiAdPrivilegedAccount`
into `Privileged.ps1`. No unit test imports one of these helpers by path.

A byte-order mark at the start of one of the source files was dropped.
It marks the encoding of a file and is not part of the function; in the middle of a file it would
hide the function after it.

Load time: measured together with the slice for #85, see there.

## Slice for #89: Conversion, Dns, DirectoryRead, ObjectClass, Trust, DnReference, Delegation, Silo, Selection

66 helpers are merged verbatim into nine files in `pack/helpers/`: `Conversion.ps1` (20),
`Dns.ps1` (11), `DirectoryRead.ps1` (9), `ObjectClass.ps1` (8), `Trust.ps1` (4),
`DnReference.ps1` (4), `Delegation.ps1` (3), `Silo.ps1` (4) and `Selection.ps1` (3); the
PowerShell AST text of every function is identical to its original (398 functions in the base
and in the tree, 0 different). `DirectoryRead.ps1` also takes `Get-MtAnssiAdCriticalObjectScope`,
CriticalTarget and DirectUser helpers. There is no `Krbtgt.ps1` on this branch: its one helper,
`Get-MtAnssiAdKrbtgtLink`, goes into `Rodc.ps1` with #88, because only two RODC helpers call it.
No reference to a deleted path remains in `unit`, `tools`, `pack` or the documentation.
With this slice alone, `pack/helpers/` holds 245 files (302 before, counted with `git ls-files`).

The byte-order marks at the start of five of the source files were dropped. Such a mark
gives the encoding of a file and is not part of the function; in the middle of a file it would
hide the function after it.

Load time: measured together with the slice for #85, see there.
