This test checks that the password policy of every privileged user account is strong enough.

ANSSI recommends, for privileged accounts, a password policy that forces a change at least every 3 years and requires a length of 8 characters or more. Passwords should not be changed too often either: short lifetimes push users to statistically weaker passwords.

#### Remediation action

Apply a fine-grained password policy (PSO) to the privileged groups, or strengthen the domain password policy, so that the policy of each account in the result requires at least 8 characters and a change at least every 3 years. A PSO applies to a user or to a global security group; the one with the lowest precedence wins.

#### How the test works

For each privileged user account, enabled or disabled, the pack reads `msDS-ResultantPSO`, the
PSO the domain controllers apply to it, with one read-only LDAP search per 100 accounts, by
distinguished name. The PSO is looked up among the PSOs Maester collects. An account without a
resultant PSO gets the domain password policy, as Maester collects it.

The test fails when the policy has a minimum length below 8, a maximum password age of "never"
(Maester gives 0), or a maximum age above 3 years (1095 days). The result names the policy and
its weaknesses. Computer accounts are not evaluated: password policies do not apply to them. The
test does not check whether an account has a password that never expires (ANSSI-AD-015) or how old
its password is (ANSSI-AD-021).

An account cannot be assessed when the read does not return it, when its resultant PSO is not
among the PSOs Maester collected, or when the values of its policy were not read. The test is
skipped when Maester did not return the PSOs.

An account returned without `msDS-ResultantPSO` has no PSO, or one the identity cannot see: by
default only Domain Admins can read PSOs. The test judges it by the domain policy only when the
pack's own read proves that its identity can read PSOs: one search,
`(|(objectClass=msDS-PasswordSettingsContainer)(objectClass=msDS-PasswordSettings))`, must return
the `whenCreated` of the container of the PSOs, which has the same default permissions, or the
`msDS-MinimumPasswordLength` of a PSO, and no object without its value. The PSOs that Maester
collected are no proof: Maester can read them with a credential that the pack does not have.
Otherwise the account is not assessed, whether the domain policy is weak or strong.

Limit: a passing result gives the number of accounts judged by the domain policy. An identity that
can read the PSOs but not the `msDS-ResultantPSO` of an account sees no PSO for it, and the test
then judges the domain policy. The result names the identity that read.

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

- [ANSSI Active Directory checkpoints: Privileged group members with weak password policy](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_privileged_members_password)
- [Microsoft: Fine-grained password policies](https://learn.microsoft.com/windows-server/identity/ad-ds/get-started/adac/fine-grained-password-policies)
- [Microsoft: MS-ADTS, msDS-ResultantPSO](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/ad735d45-ba6a-42fc-a41c-e91ced8e72d9)

<!--- Results --->

%TestResult%
