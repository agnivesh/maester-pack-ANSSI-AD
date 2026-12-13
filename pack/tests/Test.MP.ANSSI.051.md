This test checks that every member of a privileged group has its `adminCount` attribute set to 1.

When an account becomes a member of a protected group, directly or through nested groups, the domain controller holding the PDC emulator role copies the security descriptor of the `AdminSDHolder` object onto it and sets its `adminCount` attribute to 1. Every privileged group of ANSSI is a protected group. ANSSI reads an `adminCount` that is 0 or empty as the result of an intentional change, which may aim at hiding the account from the security tools that look for this attribute.

#### Remediation action

Find out why the `adminCount` of each account in the result was changed, then set it back to 1:

```powershell
Set-ADObject -Identity '<distinguished name>' -Replace @{ adminCount = 1 }
```

#### How the test works

The test reads `adminCount` of every account that is a member of a privileged group through the
`member` attribute (directly or through nested groups), user or computer, enabled or disabled, with
one read-only LDAP search per 100 accounts, by distinguished name. It fails when the value is not
1. Accounts that are privileged only through their primary group are not evaluated: the protection
of AdminSDHolder follows the `member` attribute.

Active Directory leaves out an attribute the identity cannot read, so an unset value and an
unreadable one look the same. An account returned without `adminCount` is reported as "not set"
when the same read returned `adminCount` for another member of a privileged group: the identity can
then read the attribute. The result says how many accounts were judged this way; a restriction on
one account alone would make it a false finding. When the read returned `adminCount` for no
account, the accounts without it are not assessed, and the result names up to ten of them. An
account the read does not return is not assessed either.

An unset value is not always a change made by someone. The SDProp process sets `adminCount` on the
PDC emulator every 60 minutes by default, so an account added to a privileged group since its last
run has none yet: run the test again later. `dSHeuristics` can also exclude an operator group from
the protection: its members then get no `adminCount`. ANSSI reports an unset value in every case,
and so does the test; the result names these causes.

The test does not check the `dSHeuristics` setting that can remove the operator groups from the
protection (ANSSI-AD-016 checks dangerous `dSHeuristics` values), nor accounts that keep
`adminCount` 1 after leaving the privileged groups.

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

- [ANSSI Active Directory checkpoints: Privileged groups members having an adminCount attribute which is null or 0](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_privileged_members_no_admincount)
- [Microsoft: Appendix C, protected accounts and groups in Active Directory](https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)
- [Microsoft: Admin-Count attribute](https://learn.microsoft.com/windows/win32/adschema/a-admincount)

<!--- Results --->

%TestResult%
