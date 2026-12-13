This test checks that no privileged account has its secrets cached on a read-only domain controller (RODC).

An RODC keeps the password secrets only of the accounts its password replication policy allows. RODCs are often placed where they are more exposed than the other domain controllers. If a privileged account is revealed on an RODC, whoever takes over that RODC can take over the account, and with it the domain. Privileged groups are not revealed by default.

#### Remediation action

Make sure the never-reveal list of each RODC holds the privileged groups (ANSSI-AD-065): Administrators (S-1-5-32-544), Domain Admins (RID 512), Account Operators (S-1-5-32-548), Server Operators (S-1-5-32-549), Backup Operators (S-1-5-32-551) and Denied RODC Password Replication Group (RID 572), on the Password Replication Policy tab of the RODC. Then change the password of every account in the result: its secrets already left the writable domain controllers.

#### How the test works

The RODCs come from the data Maester collects: a computer account is an RODC when its
`userAccountControl` has `PARTIAL_SECRETS_ACCOUNT`, when a read-only domain controller entry of the
configuration partition points to it, or when its primary group is Read-only Domain Controllers
(521). The pack's own search described below can return an RODC that Maester did not, since the two
can read as different identities: it is added, unless its `userAccountControl` shows a writable
domain controller, and the result shows its account name, or its distinguished name when the
account name was not read. A domain passes as having no RODC only when neither found one. The test
is skipped when the search fails, when the computers or the domain controller entries were not read
or are empty, or when no domain controller account is found: an RODC could then be hidden.

A domain controller entry of the configuration partition can name a computer account that neither
returned, or that Maester returned without its `userAccountControl` and the search did not return.
That domain controller may be an RODC, so it counts as not assessed and the test does not pass. The
same holds for an entry that names no computer account, since not even its domain is known; the
result names it. Without such an entry, an RODC that neither can read goes unnoticed: the result of a test that
passes says so. List Object mode (see below) can hide an RODC as well, so the test does not pass
when the mode is on, even when no RODC is found.

Maester does not collect `msDS-RevealedList`, so the pack reads it with one read-only LDAP search
limited to the computer accounts with `PARTIAL_SECRETS_ACCOUNT` or the primary group 521, read in
ranges to the end of long lists. Each value names a secret attribute and the account it belongs to.
Active Directory builds the list from `msDS-RevealedUsers`, which keeps every secret ever sent to
the RODC, and leaves out the secrets that changed since: after the password change that the
remediation asks for, the account leaves the list. The test fails when a privileged account, user
or computer, enabled or disabled, is in the list (distinguished names compared without regard to
case); the result lists the RODCs that hold its secrets.

An RODC that the read did not return, returned without `msDS-RevealedList`, or returned with a
value of an unknown form cannot be assessed: an RODC normally holds the secrets of its own computer
account and of its `krbtgt_` account, and Active Directory leaves out an attribute the identity
cannot read. When the test finds nothing but such RODCs exist, it is skipped and gives their
number. When it finds an account anyway, it fails and gives their number in the result.

How the test finds the privileged accounts:

- ANSSI's checklist names the privileged groups: Administrators (S-1-5-32-544), Domain Admins
  (RID 512), Domain Controllers (516), Schema Admins (518), Enterprise Admins (519), Key Admins
  (526), Enterprise Key Admins (527), Account Operators (S-1-5-32-548), Server Operators
  (S-1-5-32-549), Print Operators (S-1-5-32-550) and Backup Operators (S-1-5-32-551). The test
  finds them among the groups Maester collects by their SID, never by their name.
- An account is privileged when it is a member of one of them: directly, through nested groups,
  or through its primary group (`primaryGroupID`). The users, computers and groups come from
  Maester. Maester does not collect the `member` attribute of the groups or the
  `primaryGroupID` of the users, so the pack reads them with read-only LDAP searches under
  the domain naming context: `(objectClass=group)` with `member`, read in ranges to the end of
  long lists, and `(&(objectCategory=person)(objectClass=user))` with `primaryGroupID`. The
  searches use the domain controller and the TLS mode of Maester's connection and bind with no
  credential, as the identity that runs Maester; the result names that identity. When Maester
  was given a credential, the pack cannot use it, and the result says so. The pack reads them
  once per run and reuses them in the other checks of the run.
- For these groups and every group nested in them, the pack also searches `(memberOf=<group>)`,
  with up to 100 groups in one search per nesting level, and takes the members of both reads:
  `memberOf` is read on each member, so it finds members in the domain when only the `member`
  attribute of the group is hidden. When it finds one that the group does not list, others may be
  hidden, and the list is incomplete.
- The list is incomplete when a member of a privileged group cannot be followed: an object of
  another domain or forest, or a group whose members were not read; or when the primary group of a
  user or computer was not read, or the pack read a user with a privileged primary group that
  Maester did not return. It is incomplete too when a privileged group that the domain always holds
  is missing (the operator groups and Domain Controllers; in the forest root domain also Schema
  Admins and Enterprise Admins), when a group was returned without its SID, or when no user account
  is privileged, since the built-in Administrator is one by default. The test then does not pass:
  it is skipped when it finds nothing, and it gives the reason when it fails.
- In a child domain, Administrators holds the Enterprise Admins group of the forest root by
  default. A domain controller of the child domain does not hold the members of that group, so they
  are not checked there: every pass and every failure says so. **Run the pack against the forest
  root domain too.** Neither run judges an account of this domain that is an administrator only
  through that group: the run against the root names it as a member that could not be followed, and
  does not pass. This one group does not make the list incomplete. The test recognizes it by its
  SID (the SID of the forest root followed by 519), never by its name: the pack reads `member`
  again with the LDAP control for extended names (1.2.840.113556.1.4.529), which returns the SID
  with each name. The SID of the root comes from the `nCName` of its cross-reference in the
  configuration partition. If one of the two SIDs does not come back, the group cannot be followed
  and the list is incomplete.
- In the forest root domain, accounts and groups of child domains in a privileged group, such as
  Enterprise Admins, cannot be followed, and the list is incomplete.
- The groups, and the accounts that are privileged only through their primary group, are found by
  searches. In List Object mode (third character of `dSHeuristics` is 1, which is not the default),
  whoever controls an object can hide it alone from an identity that lacks the List Contents right
  on its container, and nothing shows that it is missing. When the mode is on, or Maester did not
  return the configuration that holds it, the list is incomplete. When `dSHeuristics` returns no
  value, as by default, the test can still pass, and the result says that the mode could be on: an
  attribute that is not readable looks the same.
- An object can hide its class, and a search by class then misses it. A member of a privileged
  group, or of a group nested in one, that hides its class cannot be followed, and the list is
  incomplete. Accounts whose primary group is one of these groups are also searched by
  `primaryGroupID` alone, and Key Admins and Enterprise Key Admins by their SID when Maester did not
  return them, so they cannot hide in this way. A group that hides its class and is in no privileged
  group makes nobody privileged and does not count. Two things go unnoticed, and the test can still
  pass: an account that is privileged only through its primary group and hides both its class and
  its `primaryGroupID`, and objects in a container whose contents the identity may not list, which
  whoever owns an organizational unit can arrange. The result names the second limit.
- Active Directory leaves out an attribute the identity cannot read, so a group without `member`,
  for which `memberOf` shows no member either, is empty or unreadable. Administrators and Domain
  Admins are not empty by default, so either of them returned without `member` makes the list
  incomplete. Schema Admins and Enterprise Admins may be empty, as ANSSI asks: when Administrators
  and Domain Admins show members, they are taken as empty and the result names them. The other
  privileged groups are empty by default and are taken as empty. Nested groups without members are
  taken as empty too, and the result names up to ten of them. A nested group that returns no member
  but is the primary group of some accounts, as Domain Users normally is, is named apart: only
  these accounts were found. A restriction that hides the members of one of these groups in both
  reads would go unnoticed.
- Only the accounts of the domain that was collected are evaluated. An account whose properties are
  all hidden from the identity and that is privileged only through its primary group cannot be seen.
- The test is skipped when the domain, its SID, the users, the computers or the groups were not
  read or are empty, when Administrators or Domain Admins is not among the groups, or when the
  pack cannot read the members or the primary groups (the result gives the error).

#### Related links

- [ANSSI Active Directory checkpoints: Privileged users revealed on RODC](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_rodc_priv_revealed)
- [Microsoft: MS-ADTS, msDS-RevealedList](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/4ffbc8e2-4701-492b-a63b-29f76ec62b15)
- [Microsoft: Get-ADDomainControllerPasswordReplicationPolicyUsage](https://learn.microsoft.com/powershell/module/activedirectory/get-addomaincontrollerpasswordreplicationpolicyusage)

<!--- Results --->

%TestResult%
