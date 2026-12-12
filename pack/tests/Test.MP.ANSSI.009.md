This test checks that no domain controller and no krbtgt account allows resource-based constrained delegation.

Resource-based constrained delegation is configured on the target of the delegation, through a security descriptor stored in its `msDS-AllowedToActOnBehalfOfOtherIdentity` attribute. Every account that descriptor allows can authenticate to the target with the identity of any user. If the target is a domain controller, those accounts get complete delegation to a privileged service of Active Directory, which leads to the compromise of the forest. ANSSI asks that delegation to privileged resources, such as domain controllers, not be used.

#### Remediation action

Delete the attribute on each account in the result. For a computer account:

```powershell
Set-ADComputer <COMPUTER> -PrincipalsAllowedToDelegateToAccount $null
```

For a krbtgt account, use `Set-ADUser` with the same parameter. Before the change, read the accounts the descriptor allows (`Get-ADComputer <COMPUTER> -Properties PrincipalsAllowedToDelegateToAccount`) and find out who configured it: an unexplained value can be the trace of a compromise.

#### How the test works

The domain controllers come from the data Maester collects: a computer account is a domain
controller when its `userAccountControl` has `SERVER_TRUST_ACCOUNT` or `PARTIAL_SECRETS_ACCOUNT`,
when a domain controller entry of the configuration partition points to it, or when its primary
group is Domain Controllers (516) or Read-only Domain Controllers (521).

Maester does not collect `msDS-AllowedToActOnBehalfOfOtherIdentity`, so the pack reads the
objects that have it with one read-only LDAP search: filter
`(msDS-AllowedToActOnBehalfOfOtherIdentity=*)` under the domain naming context, attribute
`sAMAccountName`, and the descriptor itself as bytes. The search uses the domain controller and
the TLS mode of Maester's connection and binds with no credential, as the identity that runs
Maester; the result names that identity. When Maester was given a credential, the pack cannot use
it, and the result says so.

An object is reported when it is the computer account of a domain controller or read-only domain
controller of the domain (distinguished names compared without regard to case), or a krbtgt
account (`sAMAccountName` `krbtgt`, or `krbtgt_` followed by a number for a read-only domain
controller). The attribute is reported whatever it holds, even a descriptor that allows no
account: ANSSI asks that the attribute be deleted.

What the test does not check:

- The accounts the descriptor allows. The pack does not parse security descriptors yet, so the
  result gives the size of the descriptor, not the accounts. The verdict does not depend on them.
- Privileged services other than domain controllers and krbtgt, such as the servers of the
  administration tier or privileged accounts. ANSSI's checkpoint covers every privileged service;
  the pack does not resolve privileged accounts yet.
- Domain controllers of other domains of the forest.
- Constrained delegation configured on the source account (ANSSI-AD-008 and ANSSI-AD-010) and
  unconstrained delegation (ANSSI-AD-011).

The test does not pass on data it could not read:

- If the read of the computers or the domain controller entries fails or returns none, or no
  domain controller account is found (a domain always has one), the test is skipped.
- If the pack cannot read the attribute, the test is skipped with the error. An identity that
  cannot read `msDS-AllowedToActOnBehalfOfOtherIdentity` sees no object with it: the test cannot
  tell this from a compliant domain. The result names the identity that read.
- An object with the attribute that is no domain controller and whose `sAMAccountName` was not read
  could be a krbtgt account, so it cannot be assessed. When the test finds nothing but such objects
  exist, it is skipped and gives their number. When it finds an account anyway, it fails and gives
  their number in the result.

#### Related links

- [ANSSI Active Directory checkpoints: Resource-based constrained delegation on privileged services](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_delegation_sourcedeleg)
- [Microsoft: Kerberos constrained delegation overview, resource-based constrained delegation](https://learn.microsoft.com/windows-server/security/kerberos/kerberos-constrained-delegation-overview)
- [Microsoft: ms-DS-Allowed-To-Act-On-Behalf-Of-Other-Identity attribute](https://learn.microsoft.com/windows/win32/adschema/a-msds-allowedtoactonbehalfofotheridentity)
- [Microsoft: Set-ADComputer, PrincipalsAllowedToDelegateToAccount](https://learn.microsoft.com/powershell/module/activedirectory/set-adcomputer)
- [Microsoft: krbtgt_##### accounts of read-only domain controllers](https://learn.microsoft.com/troubleshoot/windows-server/windows-security/kdc-service-on-rodc-cant-start-error-1450)

<!--- Results --->

%TestResult%
