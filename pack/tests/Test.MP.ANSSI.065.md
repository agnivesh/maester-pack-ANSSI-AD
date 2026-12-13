This test checks that the never-reveal list of every read-only domain controller (RODC) holds the default privileged groups.

An RODC caches the passwords of the accounts its password replication policy allows. The `msDS-NeverRevealGroup` attribute of the RODC lists the accounts and groups whose secrets it must never cache, whatever else allows them; the groups in it are expanded recursively. If a privileged group is missing from the list, the password of a member could be cached on the RODC, which is often placed in a less protected site, and an attacker who compromises the RODC could extract it.

#### Remediation action

Add the missing groups to the "Denied" list of the password replication policy of each RODC in the result, on the Password Replication Policy tab of its computer account in Active Directory Users and Computers, or with PowerShell:

```powershell
Add-ADDomainControllerPasswordReplicationPolicy -Identity <RODC> -DeniedList `
    'Administrators', 'Server Operators', 'Account Operators', 'Backup Operators', `
    'Denied RODC Password Replication Group'
```

ANSSI asks for at least these entries:

- Administrators (S-1-5-32-544);
- Server Operators (S-1-5-32-549);
- Account Operators (S-1-5-32-548);
- Backup Operators (S-1-5-32-551);
- Denied RODC Password Replication Group (S-1-5-21-domain-572).

#### How the test works

The RODCs come from the data Maester collects: a computer account is an RODC when its
`userAccountControl` has `PARTIAL_SECRETS_ACCOUNT`, when a read-only domain controller entry of the
configuration partition points to it, or when its primary group is Read-only Domain Controllers
(521). The pack's own search described below can return an RODC that Maester did not, since the two
can read as different identities: it is added, unless its `userAccountControl` shows a writable
domain controller, and assessed like the others. The result names the RODCs that only one of the
two found, up to ten for each. A domain passes as having no RODC only when neither found one.

A domain controller entry of the configuration partition can name a computer account that neither
returned, or that Maester returned without its `userAccountControl` and the search did not return.
That domain controller may be an RODC, so it counts as not assessed and the test does not pass. The
same holds for an entry that names no computer account, since not even its domain is known; the
result names it. Without such an entry, an RODC that neither can read goes unnoticed: the result of
a test that passes says so.

In List Object mode (third character of `dSHeuristics` is 1, which is not the default), whoever
controls an object can hide it alone, so the test does not pass. Nor does it pass when Maester did
not return the configuration, which holds `dSHeuristics`. When `dSHeuristics` returns no value, as
by default, the test can still pass, and the result says that the mode could be on: an attribute
that is not readable looks the same.

The required groups are found among the groups Maester collects by their SID, which also works when
their names are translated.

Maester does not collect `msDS-NeverRevealGroup`, so the pack reads it with one read-only LDAP
search under the domain naming context, limited to the computer accounts with
`PARTIAL_SECRETS_ACCOUNT` or the primary group 521. The search uses the domain controller and the
TLS mode of Maester's connection and binds with no credential, as the identity that runs Maester;
the result names that identity. When Maester was given a credential, the pack cannot use it, and
the result says so.

An RODC is reported when a required group is not a direct entry of its list (distinguished names
compared without regard to case). A required group reached only through another group of the list
is reported as missing: ANSSI asks for the entries themselves. An empty list misses every group.
The test does not check the "Allowed" list (ANSSI-AD-066) or the members of the Denied RODC
Password Replication Group (ANSSI-AD-068). Only the RODCs of the domain that was collected are
evaluated.

The test does not pass on data it could not read:

- If the domain, its SID, the computers, the groups or the domain controller entries were not read,
  or one of the collections is empty (a domain always holds them), the test is skipped.
- If no domain controller account is among the computers (a domain always has one), the test is
  skipped.
- If the pack's search fails, the test is skipped with the error, also when Maester returned no
  RODC. An identity that cannot read `msDS-NeverRevealGroup` sees an empty list: the RODC is
  reported, the test does not pass.
- An RODC that the search did not return, or a required group that is not among the collected
  groups, cannot be fully assessed. When the test finds no gap but such cases exist, it is skipped
  and gives their number. When it finds one anyway, it fails and gives their number in the
  result, an RODC with a gap included, and names the required groups that were not found.

#### Related links

- [ANSSI Active Directory checkpoints: Dangerous configuration of read-only domain controllers (RODC) (neverReveal)](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_rodc_never_reveal)
- [Microsoft: ms-DS-Never-Reveal-Group attribute](https://learn.microsoft.com/windows/win32/adschema/a-msds-neverrevealgroup)
- [Microsoft: Add-ADDomainControllerPasswordReplicationPolicy](https://learn.microsoft.com/powershell/module/activedirectory/add-addomaincontrollerpasswordreplicationpolicy)
- [Microsoft: Well-known SIDs](https://learn.microsoft.com/windows/win32/secauthz/well-known-sids)

<!--- Results --->

%TestResult%
