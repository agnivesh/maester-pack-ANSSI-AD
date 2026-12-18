This test checks that no domain controller, krbtgt account or other privileged account allows resource-based constrained delegation.

Resource-based constrained delegation is configured on the target of the delegation, through a security descriptor stored in its `msDS-AllowedToActOnBehalfOfOtherIdentity` attribute. Every account that descriptor allows can authenticate to the target with the identity of any user. If the target is a domain controller, those accounts get complete delegation to a privileged service of Active Directory, which leads to the compromise of the forest. ANSSI asks that delegation to privileged resources, such as domain controllers, not be used.

#### Remediation action

Delete the attribute on each account in the result. For a computer account:

```powershell
Set-ADComputer <COMPUTER> -PrincipalsAllowedToDelegateToAccount $null
```

For a user or krbtgt account, use `Set-ADUser` with the same parameter. Before the change, read the accounts the descriptor allows (`Get-ADComputer <COMPUTER> -Properties PrincipalsAllowedToDelegateToAccount`) and find out who configured it: an unexplained value can be the trace of a compromise.

#### How the test works

The domain controllers come from the data Maester collects: a computer account is a domain
controller when its `userAccountControl` has `SERVER_TRUST_ACCOUNT` or `PARTIAL_SECRETS_ACCOUNT`,
when a domain controller entry of the configuration partition points to it, or when its primary
group is Domain Controllers (516) or Read-only Domain Controllers (521).

The other privileged accounts are the members, direct, nested or through their primary group, of
the privileged groups ANSSI's checklist names. The test finds them as ANSSI-AD-015 does, with the
pack's own read of the members of the groups and the primary groups of the users.

Maester does not collect `msDS-AllowedToActOnBehalfOfOtherIdentity`, so the pack reads the
objects that have it with one read-only LDAP search: filter
`(msDS-AllowedToActOnBehalfOfOtherIdentity=*)` under the domain naming context, attribute
`sAMAccountName`, and the descriptor itself as bytes. The search uses the domain controller and
the TLS mode of Maester's connection and binds with no credential, as the identity that runs
Maester; the result names that identity. When Maester was given a credential, the pack cannot use
it, and the result says so.

An object is reported when it is the computer account of a domain controller or read-only domain
controller of the domain or another privileged account (distinguished names compared without regard
to case), or a krbtgt account (`sAMAccountName` `krbtgt`, or `krbtgt_` followed by a number for a
read-only domain controller), and its `msDS-AllowedToActOnBehalfOfOtherIdentity` security
descriptor grants at least one effective Allow ACE. Empty or deny-only DACLs are ignored. Allowed
principals are resolved from Users, Computers, Groups, and well-known SIDs, falling back to the raw
SID when unresolved.

What the test does not check:

- Servers that are sensitive for another reason than their account being in a privileged group,
  such as certification authorities or administration servers.
- Domain controllers of other domains of the forest, and accounts of other domains: their
  objects are not readable from here, and the passing result says so. Run the pack against
  each domain.
- In a child domain, the members of Enterprise Admins of the forest root, who administer the domain
  too. Every pass and every failure says so: run the pack against the forest root domain too.
  Neither run judges an account of this domain that is an administrator only through that group:
  the run against the root names it as a member that could not be followed, and does not pass.
- Constrained delegation configured on the source account (ANSSI-AD-008 and ANSSI-AD-010) and
  unconstrained delegation (ANSSI-AD-011).

The test does not pass on data it could not read:

- If the privileged accounts could not be listed, or the list may be incomplete (see
  ANSSI-AD-015), a target the test does not recognize may be privileged. When the test finds
  nothing but another object has the attribute, it is skipped with the reason. When it finds one
  anyway, it fails and gives the reason in the result. When no object has the attribute, the list
  is not needed and the test passes.
- The privileged accounts and the objects with the attribute are found by searches. In List Object
  mode (third character of `dSHeuristics` is 1, which is not the default), whoever controls an
  object can hide it alone from an identity that lacks the List Contents right on its container, and
  nothing shows that it is missing. When the mode is on, or Maester did not return the configuration
  that holds it, the test does not pass, even when it finds none. When `dSHeuristics` returns no
  value, as by default, the test can still pass, and the result says that the mode could be on: an
  attribute that is not readable looks the same.
- If the read of the computers or the domain controller entries fails or returns none, or no
  domain controller account is found (a domain always has one), the test is skipped.
- If the pack cannot read the attribute, the test is skipped with the error. An identity that
  cannot read `msDS-AllowedToActOnBehalfOfOtherIdentity` sees no object with it: the test cannot
  tell this from a compliant domain. The result names the identity that read.
- An object with the attribute that is no domain controller and whose `sAMAccountName` was not read
  could be a krbtgt account, so it cannot be assessed. An object whose security descriptor bytes are
  missing or cannot be parsed cannot be assessed either, and neither can one whose Allow entry an
  earlier Deny entry for a group may cancel: an access check matches Deny entries against every
  group of the allowed account, and that membership is not assessed. When the test finds nothing but such
  objects exist, it is skipped and gives their number. When it finds an account anyway, it fails
  and gives their number in the result.

#### Related links

- [ANSSI Active Directory checkpoints: Resource-based constrained delegation on privileged services](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_delegation_sourcedeleg)
- [Microsoft: Kerberos constrained delegation overview, resource-based constrained delegation](https://learn.microsoft.com/windows-server/security/kerberos/kerberos-constrained-delegation-overview)
- [Microsoft: ms-DS-Allowed-To-Act-On-Behalf-Of-Other-Identity attribute](https://learn.microsoft.com/windows/win32/adschema/a-msds-allowedtoactonbehalfofotheridentity)
- [Microsoft: Set-ADComputer, PrincipalsAllowedToDelegateToAccount](https://learn.microsoft.com/powershell/module/activedirectory/set-adcomputer)
- [Microsoft: krbtgt_##### accounts of read-only domain controllers](https://learn.microsoft.com/troubleshoot/windows-server/windows-security/kdc-service-on-rodc-cant-start-error-1450)

<!--- Results --->

%TestResult%
