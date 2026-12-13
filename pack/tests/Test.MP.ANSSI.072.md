This test checks that group nesting has no loop.

A loop exists when groups are, through nesting, members of each other, for example group A is a member of group B and group B is a member of group A, or when a group is a member of itself. A loop gives no extra rights in Active Directory, but it can make the tools used to review group membership, and the scripts that expand nested groups, fail or give wrong answers.

#### Remediation action

For each loop in the result, find out which membership is intended and remove the others, so that the nesting goes in one direction only. ANSSI recommends this for hygiene.

#### How the test works

Maester does not collect the members of the groups, so the pack reads them with one read-only
LDAP search: filter `(|(objectClass=group)(member=*))` under the domain naming context, attributes
`name`, `objectClass`, `member` and `memberOf`. The second part of the filter finds a group that
hides its class: Active Directory treats a value the identity cannot read as absent, in the filter
too, so `(objectClass=group)` alone would miss it. Objects whose class can be read and is
not group are left out; those that hide their class are counted as not assessed. A long list is read
in ranges to its end. The search uses the domain controller and the TLS mode of Maester's connection and binds with no credential, as the identity
that runs Maester; the result names that identity. When Maester was given a credential, the pack
cannot use it, and the result says so.

The test builds the graph of the groups that hold other groups of the domain (distinguished names
compared without regard to case). A nesting shows in two places: in `member` of the group that
holds, and in `memberOf` of the group that is held, a back link that the directory derives from
`member`. Each is checked for read access against the security descriptor of its own object. The
test keeps a nesting when either side shows it. It then looks for the strongly connected
components of the graph: each set of groups that reach each other through nesting is one loop,
and a group that holds itself is a loop of one. Each loop is listed once, with its groups and its
size.

The test sees the groups of the domain that was collected. A loop that goes through a group of
another domain of the forest, or of another forest, is not found. Membership through the primary
group (`primaryGroupID`) is not part of `member` and cannot make a loop between groups.

The test does not pass on data it could not read:

- If Maester did not return the domain, or the pack cannot read the groups, the test is skipped
  with the reason. A failure to read any range of a long member list fails the whole read.
- If the read returns no group, the test is skipped: a domain always holds built-in groups, so an
  empty answer points to missing read access.
- An object that has members but hides its class may be a group. So may an object of the domain that
  the `memberOf` of a group names but that the search did not return. Both are counted, not judged:
  the test is skipped when it finds no loop, and gives their number in the result when it finds
  one. By default every authenticated user can read the groups, so a default installation has none.
- A search finds every object of a container on which the identity has the List Contents right. In
  List Object mode (third character of `dSHeuristics` is 1, which is not the default), whoever
  controls an object can hide it from an identity without that right, and nothing shows that it is
  missing. When the mode is on, or Maester did not return the configuration that holds it, the test
  does not pass. When `dSHeuristics` returns no value, as
  by default, the result says so: an attribute that is not readable looks the same.

Limit: Active Directory treats a value the identity cannot read as absent and returns no error,
so a group whose memberships are hidden looks like an empty group. `member` and `memberOf` both
belong to the Group-Membership property set: an identity that cannot read that set sees every
group as empty, and the test can then pass on a loop it could not see. Reading `memberOf` as well
helps only when a restriction hides one of the two attributes, or applies to only one of the two
groups of a nesting. In the same way, a group that hides both its class and its memberships is missed when no
`memberOf` of another group names it, for example when all the groups of a loop do so. The passing
result states these limits and names the identity that read.

Objects in a container whose contents the identity may not list go unnoticed: whoever owns an
organizational unit can deny that right on it, also outside List Object mode. The result states this.

#### Related links

- [ANSSI Active Directory checkpoints: Loops in group memberships](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_group_loop)
- [Microsoft: Member attribute](https://learn.microsoft.com/windows/win32/adschema/a-member)
- [Microsoft: Membership property set](https://learn.microsoft.com/windows/win32/adschema/r-membership)
- [Microsoft: Is-Member-Of-DL (memberOf) attribute](https://learn.microsoft.com/windows/win32/adschema/a-memberof)
- [Microsoft: Access checks on search (MS-ADTS 3.1.1.4.3)](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/8271b44d-a755-4872-a762-1ac57152099d)
- [Microsoft: Checking Object Visibility (MS-ADTS 5.1.3.3.6)](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/4a7705f7-c61e-4020-86a7-41a44fb233e5)
- [Microsoft: Searching using range retrieval](https://learn.microsoft.com/windows/win32/adsi/attribute-range-retrieval)

<!--- Results --->

%TestResult%
