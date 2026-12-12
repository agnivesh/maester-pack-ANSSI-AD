This test checks that no privileged account has its secrets cached on a read-only domain controller (RODC).

An RODC keeps the password secrets only of the accounts its password replication policy allows, and lists them in the `msDS-RevealedUsers` attribute of its computer account. RODCs are often placed where they are more exposed than the other domain controllers. If a privileged account is revealed on an RODC, whoever takes over that RODC can take over the account, and with it the domain. Privileged groups are not revealed by default.

#### Remediation action

Make sure the never-reveal list of each RODC holds the privileged groups (ANSSI-AD-065): Administrators (S-1-5-32-544), Domain Admins (RID 512), Account Operators (S-1-5-32-548), Server Operators (S-1-5-32-549), Backup Operators (S-1-5-32-551) and Denied RODC Password Replication Group (RID 572), on the Password Replication Policy tab of the RODC. Then change the password of every account in the result: its secrets already left the writable domain controllers.

#### How the test works

The RODCs come from the data Maester collects: a computer account is an RODC when its
`userAccountControl` has `PARTIAL_SECRETS_ACCOUNT`, when a read-only domain controller entry of the
configuration partition points to it, or when its primary group is Read-only Domain Controllers
(521). A domain without an RODC passes without any read. The test is skipped when the computers or
the domain controller entries were not read or are empty, or when no domain controller account is
found: an RODC could then be hidden.

Maester does not collect `msDS-RevealedUsers`, so the pack reads it with one read-only LDAP search
limited to the computer accounts with `PARTIAL_SECRETS_ACCOUNT` or the primary group 521, read in
ranges to the end of long lists. Each value names an account whose secret attribute was replicated
to the RODC. The test fails when a privileged account, user or computer, enabled or disabled, is
among them (distinguished names compared without regard to case); the result lists the RODCs that
hold its secrets.

An RODC that the read did not return, or returned without `msDS-RevealedUsers`, cannot be assessed:
an RODC normally holds the secrets of its own computer account and of its `krbtgt_` account, and
Active Directory leaves out an attribute the identity cannot read. When the test finds nothing but
such RODCs exist, it is skipped and gives their number. When it finds an account anyway, it fails
and gives their number in the result.

How the test finds the privileged accounts:

- ANSSI's checklist names the privileged groups: Administrators (S-1-5-32-544), Domain Admins
  (RID 512), Domain Controllers (516), Schema Admins (518), Enterprise Admins (519), Key Admins
  (526), Enterprise Key Admins (527), Account Operators (S-1-5-32-548), Server Operators
  (S-1-5-32-549), Print Operators (S-1-5-32-550) and Backup Operators (S-1-5-32-551). The test
  finds them among the groups Maester collects by their SID, never by their name.
- An account is privileged when it is a member of one of them: directly, through nested groups,
  or through its primary group (`primaryGroupID`). The users, computers and groups come from
  Maester. Maester does not collect the `member` attribute of the groups or the
  `primaryGroupID` of the users, so the pack reads them with two read-only LDAP searches under
  the domain naming context: `(objectClass=group)` with `member`, read in ranges to the end of
  long lists, and `(&(objectCategory=person)(objectClass=user))` with `primaryGroupID`. The
  searches use the domain controller and the TLS mode of Maester's connection and bind with no
  credential, as the identity that runs Maester; the result names that identity. When Maester
  was given a credential, the pack cannot use it, and the result says so. The pack reads them
  once per run and reuses them in the other checks of the run.
- The list is incomplete when a member of a privileged group cannot be followed: an object of
  another domain or forest (a foreign security principal, or Enterprise Admins of the forest
  root seen from a child domain), or a group whose members were not read; or when the primary
  group of a user or computer was not read. It is incomplete too when a privileged group that the
  domain always holds is missing (the operator groups and Domain Controllers; in the forest root
  domain also Schema Admins and Enterprise Admins), when a group was returned without its SID, or
  when no user account is privileged, since the built-in Administrator is one by default. The test
  then does not pass: it is skipped when it finds nothing, and it gives the reason when it fails.
- Active Directory leaves out an attribute the identity cannot read, so a group returned without
  `member` is empty or unreadable. Administrators and Domain Admins are not empty by default, so
  either of them returned without `member` makes the list incomplete. Schema Admins and Enterprise
  Admins may be empty, as ANSSI asks: when Administrators and Domain Admins show members, they are
  taken as empty and the result names them. The other privileged groups are empty by default and
  are taken as empty. A restriction on reading the members of one of these groups alone would go
  unnoticed.
- Only the accounts of the domain that was collected are evaluated.
- The test is skipped when the domain, its SID, the users, the computers or the groups were not
  read or are empty, when Administrators or Domain Admins is not among the groups, or when the
  pack cannot read the members or the primary groups (the result gives the error).

#### Related links

- [ANSSI Active Directory checkpoints: Privileged users revealed on RODC](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_rodc_priv_revealed)
- [Microsoft: ms-DS-Revealed-Users attribute](https://learn.microsoft.com/windows/win32/adschema/a-msds-revealedusers)
- [Microsoft: Get-ADDomainControllerPasswordReplicationPolicyUsage](https://learn.microsoft.com/powershell/module/activedirectory/get-addomaincontrollerpasswordreplicationpolicyusage)

<!--- Results --->

%TestResult%
