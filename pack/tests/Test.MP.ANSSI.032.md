This test checks that the domain does not have too many privileged accounts.

A large number of accounts in privileged groups cannot be kept track of: privileged users who no longer need their rights stay in the groups, unused accounts are not disabled, and nobody can tell who is accountable for what. ANSSI sets the threshold at 50 accounts, or 3 times the number of domains in the forest.

#### Remediation action

Reduce the privileged accounts to those that are really needed, with an administration model that separates the roles. Inventory the administrative tasks and give each one to a dedicated account through a delegation of rights (for example creating and deleting user accounts, or resetting passwords), rather than through a privileged group. ANSSI's rules for the groups:

- the operator groups must be empty;
- the replication groups must be empty;
- the forest-level groups (Enterprise Admins, Schema Admins) must be empty, and filled only for the operations that need them;
- the domain-level administrator groups must not hold any service account.

#### How the test works

The test counts the privileged accounts of the domain, each once even when several privileged
groups reach it, users and computers, enabled or disabled. As ANSSI says, the built-in
Administrator account (RID 500) and the domain controller accounts are not counted. A computer
account is a domain controller when its `userAccountControl` has `SERVER_TRUST_ACCOUNT` or
`PARTIAL_SECRETS_ACCOUNT`, when a domain controller entry of the configuration partition points to
it, or when its primary group is Domain Controllers (516) or Read-only Domain Controllers (521).

The limit is 50, or 3 per domain of the forest when that is higher; the number of domains comes
from the forest data Maester collects. The result names these domains, up to 10 and then "and N more": the names show a domain that no longer exists but still has its cross-reference. The test fails when the count is over the limit, and lists
the accounts. ANSSI rates the finding at level 1 (`Critical`) when the count of accounts
deduplicated by `sAMAccountName` exceeds the limit, and at level 2 (`High`) when only the count of
distinct accounts exceeds it, both over the whole forest. This test counts one domain, where
`sAMAccountName` is unique, so the two counts coincide and the forest deduplicated count is at
least this domain's: an over-limit result here therefore fails level 1, and the test reports
level 1 (`Critical`) for every failure. On pass the severity is also `Critical`, the most severe
possible grade. Level 2 on its own can only be established forest-wide. Because Maester 3.0's
report badge uses the declared `Critical` severity unless overridden by run configuration, the
failure text states the ANSSI level and severity either way (`ANSSI level 1 (Critical)`). It
counts only the privileged accounts of the domain that was collected, while ANSSI counts those of
the whole forest: in a forest of several domains, run it in each domain. Where coverage is
complete, adding the per-domain distinct account counts establishes the Level 2 total; for
Level 1, collect the `sAMAccountName` values of every domain and deduplicate them together
before comparing with the limit, because a passing domain result gives only the count without
listing the account names, so adding the reported totals cannot establish whether Level 1
also fails.

When the list of privileged accounts may be incomplete, a count under the limit may be too low: the
test is then skipped, and the reason gives the count and the limit, so that the counts of several
domains can still be added. A count over the limit fails anyway.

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
  are not checked there: every pass and every failure says so, and that the count leaves them out.
  **Run the pack against the forest root domain too.** Neither run judges an account of this domain
  that is an administrator only through that group: the run against the root names it as a member
  that could not be followed, and does not pass. This one group does not make the list incomplete.
  The test recognizes it by its SID (the SID of the forest root followed by 519), never by its
  name: the pack reads `member` again with the LDAP control for extended names
  (1.2.840.113556.1.4.529), which returns the SID with each name. The SID of the root comes from
  the `nCName` of its cross-reference in the configuration partition. If one of the two SIDs does
  not come back, the group cannot be followed and the list is incomplete.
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

- The test is also skipped when the domain controller entries or the domains of the forest were not
  read.

#### Related links

- [ANSSI Active Directory checkpoints: Large privileged group member count](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_privileged_members)
- [Microsoft: Implementing least-privilege administrative models](https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/implementing-least-privilege-administrative-models)

<!--- Results --->

%TestResult%
