This test checks that the reveal list of every read-only domain controller (RODC) holds no built-in, usually privileged, account or group.

An RODC caches the passwords of the accounts its password replication policy allows. The `msDS-RevealOnDemandGroup` attribute of the RODC lists the accounts and groups whose secrets it may cache. The accounts and groups whose RID (the last number of the SID) is lower than 1000 are those that Windows creates, such as Domain Admins (512), Administrators (544) or the built-in Administrator account (500), and most of them are privileged. If one of them is in the list, its password, or the passwords of its members, could be cached on the RODC, which is often placed in a less protected site, and an attacker who compromises the RODC could extract them.

#### Remediation action

Remove the entries of the result from the "Allowed" list of the password replication policy of each RODC, on the Password Replication Policy tab of its computer account in Active Directory Users and Computers, or with PowerShell:

```powershell
Remove-ADDomainControllerPasswordReplicationPolicy -Identity <RODC> -AllowedList '<entry>'
```

Allow only the accounts of the site of the RODC, through a dedicated group. Then check which passwords the RODC has already cached (the Accounts whose passwords are stored on this Read-only Domain Controller list, or `Get-ADDomainControllerPasswordReplicationPolicyUsage -Identity <RODC> -RevealedAccounts`) and reset those of privileged accounts.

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

Maester does not collect `msDS-RevealOnDemandGroup`, so the pack reads it with one read-only LDAP
search under the domain naming context, limited to the computer accounts with
`PARTIAL_SECRETS_ACCOUNT` or the primary group 521. The search uses the domain controller and the
TLS mode of Maester's connection and binds with no credential, as the identity that runs Maester;
the result names that identity. When Maester was given a credential, the pack cannot use it, and
the result says so.

Each entry of the list is resolved to its SID through the users, computers and groups Maester
collects (distinguished names compared without regard to case). A foreign security principal,
such as Authenticated Users (S-1-5-11), carries its SID in its name. An RODC is reported when an
entry, user or group, has a RID lower than 1000. The Allowed RODC Password Replication Group
(RID 571) is accepted: Windows puts it in the list of every RODC, it is empty by default and it is
not a privileged group. ANSSI-AD-067 checks that it stays empty.

The test reads the direct entries of the list only: a privileged account reached through a custom
group of the list is not reported. ANSSI-AD-052 reports privileged accounts whose password an RODC
has already cached. Only the RODCs of the domain that was collected are evaluated. The Microsoft
Entra Kerberos server object (`AzureADKerberos`) is kept in scope because its reveal list matters.

The test does not pass on data it could not read:

- If the domain, its SID, the users, the computers, the groups or the domain controller entries
  were not read, or one of the collections is empty (a domain always holds them), the test is
  skipped.
- If no domain controller account is among the computers (a domain always has one), the test is
  skipped.
- If the pack's search fails, the test is skipped with the error, also when Maester returned no
  RODC.
- An RODC returned with an empty list is not assessed. Windows puts the Allowed RODC Password
  Replication Group in the list when it installs an RODC, and an identity that cannot read
  `msDS-RevealOnDemandGroup` also sees an empty list: the test cannot tell the two apart, so it
  never counts an empty list as compliant. If an administrator emptied the list on purpose, the
  test stays skipped for that RODC.
- An RODC that the search did not return, an RODC with an empty list, or an entry that cannot be
  resolved to a SID through the collected users, computers and groups (for example an object of
  another domain of the forest, or one whose SID Maester did not return), cannot be fully
  assessed. When the test finds nothing but such cases exist, it is skipped and gives their
  number. When it finds an entry anyway, it fails and gives their number in the result, an RODC
  with a finding included: an entry not judged could be privileged too.

#### Related links

- [ANSSI Active Directory checkpoints: Dangerous configuration of read-only domain controllers (RODC) (reveal)](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_rodc_reveal)
- [Microsoft: ms-DS-Reveal-OnDemand-Group attribute](https://learn.microsoft.com/windows/win32/adschema/a-msds-revealondemandgroup)
- [Microsoft: Remove-ADDomainControllerPasswordReplicationPolicy](https://learn.microsoft.com/powershell/module/activedirectory/remove-addomaincontrollerpasswordreplicationpolicy)
- [Microsoft: Well-known SIDs](https://learn.microsoft.com/windows/win32/secauthz/well-known-sids)

<!--- Results --->

%TestResult%
