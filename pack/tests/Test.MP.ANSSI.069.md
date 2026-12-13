This test checks that every krbtgt account of a read-only domain controller (RODC) still belongs to a domain controller.

Each RODC has its own krbtgt account, named `krbtgt_` followed by a number, whose keys sign the tickets that RODC issues. The computer account of the RODC points to it through its `msDS-KrbTgtLink` attribute. When an RODC is removed without a clean-up of its metadata, its krbtgt account stays in the domain. An orphan account no longer serves any RODC, but it keeps keys that sign tickets and adds an object that administrators do not monitor.

#### Remediation action

For each account in the result, confirm that no RODC uses it any more (no RODC account points to it, and no RODC of that number exists in the Domain Controllers organizational unit or in the sites), then delete it. Microsoft warns that deleting the krbtgt account of an RODC that is still in use stops its Kerberos service, so check the link again just before. Removing an RODC with the Active Directory Users and Computers console, or with a metadata clean-up, removes its krbtgt account.

#### How the test works

The user accounts come from the data Maester collects and from the pack's own search described
below, since the two can read as different identities: an account that only one of them returned is
assessed too. For each source, the result says how many accounts it missed and names up to ten.

A user is an RODC krbtgt account when its `sAMAccountName` is `krbtgt_` followed by digits only,
without regard to case, as Windows names these accounts. The built-in `krbtgt` account has no suffix and is not evaluated, nor is any other
name, such as `krbtgt_app`. These accounts are always disabled, and the test reports them whatever
their enabled state.

The pack runs one read-only LDAP search under the domain naming context, with the filter
`(|(msDS-KrbTgtLink=*)(sAMAccountName=krbtgt_*))`. It returns the `msDS-KrbTgtLink` values, which
Maester does not collect, and the accounts with their `objectClass`, `sAMAccountName`,
`userAccountControl`, `whenCreated` and `pwdLastSet`. A group or a computer of such a name is left
out; an object whose `objectClass` the identity cannot read is evaluated as a user. The
search uses the domain controller and the TLS mode of Maester's connection and binds with no
credential, as the identity that runs Maester; the result names that identity. When Maester was
given a credential, the pack cannot use it, and the result says so. A domain passes as having no
`krbtgt_` account only when neither source found one.

An account is reported when no RODC names its distinguished name in `msDS-KrbTgtLink` (compared
without regard to case). Only the link of an account with the flag `PARTIAL_SECRETS_ACCOUNT` in
`userAccountControl` counts: every RODC has it, and setting it needs the right to add a domain
controller to the domain (DS-Install-Replica). The link itself has no such protection, so whoever
can change a computer account could otherwise hide an orphan with it. The column Linked by of the
result names the accounts that link to an orphan without being an RODC. Find out who wrote such a
link before you delete the account. The test does not check that the RODC still works. An account that neither Maester nor the pack can read goes unnoticed: the result of a
test that passes says so.

In List Object mode (third character of `dSHeuristics` is 1, which is not the default), whoever
controls an object can hide it alone, so the test does not pass. Nor does it pass when Maester did not
return the configuration, which holds `dSHeuristics`. When `dSHeuristics` returns no value, as by default, the test can still pass, and the result says that the mode could be on: an
attribute that is not readable looks the same.

The test does not pass on data it could not read:

- If the read of the users fails, or returns none (a domain always holds user accounts), the test
  is skipped.
- If the pack's search fails, the test is skipped with the error, also when Maester returned no
  `krbtgt_` account. An identity that cannot read `msDS-KrbTgtLink` sees no link, so the accounts
  are reported: the test fails, it does not pass.
- When the `userAccountControl` of the only account that links to a `krbtgt_` account was not read,
  the test cannot tell whether it is an RODC. The `krbtgt_` account is then not assessed: the test
  is skipped, or fails for another account and gives the number.
- A user whose account name Maester did not read cannot be assessed, unless the pack's search
  returned it as a `krbtgt_` account. When the test finds no orphan
  but such users exist, it is skipped and gives their number. When it finds one anyway, it fails
  and gives their number in the result.

#### Related links

- [ANSSI Active Directory checkpoints: Orphan RODC krbtgt accounts](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_rodc_orphan_krbtgt)
- [Microsoft: MS-ADTS, Read-Only Domain Controller Object](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/73d11ea7-e634-453e-944d-559654cc91c5)
- [Microsoft: MS-SAMR, userAccountControl](https://learn.microsoft.com/openspecs/windows_protocols/ms-samr/a2ad3e15-b839-49dc-9fa2-ee81b85bdcb1)
- [Microsoft: ms-DS-KrbTgt-Link attribute](https://learn.microsoft.com/windows/win32/adschema/a-msds-krbtgtlink)
- [Microsoft: KDC service on an RODC can't start and generates error 1450 (deleting a krbtgt account that is still in use)](https://learn.microsoft.com/troubleshoot/windows-server/windows-security/kdc-service-on-rodc-cant-start-error-1450)
- [Microsoft: Active Directory accounts, read-only domain controllers and the KRBTGT account](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-default-user-accounts#krbtgt-account)

<!--- Results --->

%TestResult%
