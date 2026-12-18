This test checks that no SID history holds a well-known SID or the SID of a privileged account or group of the domain.

The `sIDHistory` attribute lets an account or a group carry additional security identifiers (SIDs). A domain migration fills it with the SIDs of the migrated accounts and groups, which are ordinary SIDs. A well-known SID, or the SID of a privileged account or group of a domain, has no reason to be there. Such a value gives the account the access rights of the well-known or privileged principal: an attacker can use it to grant themselves illegitimate access rights, for example by adding the SID of the Enterprise Admins group to a standard account.

#### Remediation action

Investigate why each unexpected SID was granted to the account, computer or group listed in the result. Then clear the `sIDHistory` attribute of the affected objects.

Identify the value, then remove it. For a user account, with the Active Directory PowerShell module:

```powershell
Get-ADUser -Identity <account> -Properties SidHistory | Select-Object -ExpandProperty SIDHistory
Set-ADUser -Identity <account> -Remove @{SIDHistory='S-1-5-21-...'}
```

#### How the test works

The test reads the `sIDHistory` attribute of the users, computers and groups of the domain, including the disabled accounts, and reports each value that is:

- **Well-known SID**: the SID does not start with `S-1-5-21`. Examples: Everyone `S-1-1-0`,
  SYSTEM `S-1-5-18`, built-in Administrators `S-1-5-32-544`, a service SID `S-1-5-80-...`.
- **Privileged domain SID**: the SID has the form `S-1-5-21-a-b-c-rid` and its relative
  identifier (RID) is below 1000. Examples: Administrator 500, krbtgt 502, Domain Admins 512,
  Schema Admins 518, Enterprise Admins 519.

- **Privileged account or group of this domain**: the SID is the SID of an account or group of the pack's list of privileged accounts in the domain that was scanned, whatever its relative identifier. This covers a custom administrators group or an administrator account created after the domain (RID 1000 or more), which the two rules above miss. ANSSI names "a well-known SID or a domain-level privileged SID".

Well-known SIDs are the same in every domain and cannot be migrated: `DsAddSidHistory` fails for
accounts that have one. The relative identifiers below 1000 belong to the accounts and groups that
Windows creates when it creates a domain, which a migration does not copy. The SID of an ordinary
account or group, with a relative identifier of 1000 or more, is not reported by this test unless
it is in the list of privileged accounts below; ANSSI-AD-070 reports every SID history.

The list of privileged accounts and groups is the one the other privileged-access tests use (members of the ANSSI privileged groups, directly, through nested groups or through the primary group). The pack reads it only when an object has a SID history, as the identity that runs Maester, and the result says that it was compared. The list can never take away a finding and never turns a pass into a skip. When it may be incomplete (a member that could not be followed, a privileged group missing from the collected data, List Object mode), the result says so: a SID history that holds an account or group missing from the list is then not found. When the list could not be made at all, the result gives the reason and only the well-known SIDs and the domain SIDs below RID 1000 were checked.

The privileged groups of other domains and forests are a limit: a SID history that holds an ordinary-RID privileged account or group of another domain is not found, because the pack lists only the domain that was scanned. A SID of another domain with a RID below 1000 is still found. Only the objects of the domain that was collected are evaluated. The test is skipped when no user, computer or group is in the collected data.

Each row of the result table starts with the domain that holds the object, read from its
distinguished name. A row without one shows the domain that was scanned. The number of affected
objects counts each object once, so two accounts with the same name in two domains count as two.

If the read of the users, computers or groups fails, the domain controller returns nothing for
them and the test is skipped. It does not pass on an empty list.

The test never passes on data it could not assess. A SID history value cannot be assessed when it
is neither a domain SID `S-1-5-21-a-b-c-rid` nor a SID outside `S-1-5-21`: text that is not a SID
(for example bytes the collector could not decode), or a value that starts with `S-1-5-21` without
that form, such as `S-1-5-21-a-b-c`, the SID of a domain itself. The same holds for an object whose
SID history the domain controller did not return. When a well-known or privileged SID is found,
the test fails and the result says how many SID histories were not returned and how many values
could not be assessed. Otherwise it is skipped with those numbers instead of passing.

In List Object mode (third character of `dSHeuristics` is 1, which is not the default), an object can be hidden from the search without a trace. When the mode is on, or Maester did not return the configuration, so that the mode is unknown, the test does not pass: it is skipped with that reason when it finds nothing wrong. When it finds something, it fails and says so in the result. When `dSHeuristics` returned no value, as by default, the test can still pass, and the result says that the mode could be on.

#### Related links

- [ANSSI Active Directory checkpoints: Accounts or groups with unexpected SID history](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_sidhistory_dangerous)
- [Microsoft: Security identifiers, well-known SIDs](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-identifiers#well-known-sids)
- [Microsoft Defender for Identity: Unsecure SID History attributes](https://learn.microsoft.com/defender-for-identity/security-posture-assessments/accounts#unsecure-sid-history-attributes)
- [Microsoft: Using DsAddSidHistory](https://learn.microsoft.com/windows/win32/ad/using-dsaddsidhistory)

<!--- Results --->

%TestResult%
