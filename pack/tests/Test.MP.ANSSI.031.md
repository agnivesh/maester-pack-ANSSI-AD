This test checks that no user or computer account has a primary group below 1000 other than the
default of its type.

The `primaryGroupID` attribute of an account grants it an implicit membership in a group. Group IDs below 1000 are the built-in groups of the domain, such as Domain Admins (512), and are usually privileged. The membership through the primary group does not appear in the list of members of the group in some interfaces, and it does not generate the group membership change events that administrators monitor. An attacker can use it to give an account privileges while hiding the membership.

#### What ANSSI says and how it rates the risk

ANSSI notes that a primaryGroupId below 1000 usually means a privileged group, that membership through this attribute does not show in the member list of some tools, and that it can be used to hide membership.

ANSSI rates it level 1, and Maester rates it Critical to match: it hides privilege and evades group membership monitoring, so it is treated with level 1 urgency.

#### Remediation action

Reset the `primaryGroupID` attribute of the accounts in the result to the default of their type:

- user accounts: 513 (Domain Users) or 514 (Domain Guests);
- computer accounts: 515 (Domain Computers);
- domain controller accounts: 516 (Domain Controllers);
- read-only domain controller (RODC) accounts: 521 (Read-only Domain Controllers).

If the account legitimately needs the privilege of the group, add it as an explicit member of that group instead. Before the change, find out when and by whom the attribute was modified: an unexplained value can be the trace of a compromise.

#### How the test works

The test reads the primary group ID of every user and computer account, enabled or disabled: the
hidden membership applies as soon as a disabled account is enabled again. It compares the value with
the default of the account type, and fails when an account has another value lower than 1000. A user
is expected to have 513 or 514. A computer is a read-only domain controller when its
`userAccountControl` has the PARTIAL_SECRETS_ACCOUNT flag, and a writable domain controller when it
has SERVER_TRUST_ACCOUNT; any other computer is expected to have 515. The primary group itself
cannot give the type, since it is the value under test.

A user with 514 (Domain Guests) passes, whichever account it is. ANSSI and Microsoft Defender for
Identity both list 513 and 514 as the defaults for user accounts. In a new domain only the built-in
Guest account has 514.

Where the accounts come from:

- The computer accounts come from the data Maester collects.
- Maester does not collect the `primaryGroupID` of user accounts, so the pack reads them itself with
  one read-only LDAP search under the domain naming context, for the attributes `sAMAccountName`,
  `userAccountControl`, `primaryGroupID`, `objectClass` and `sAMAccountType`. The search
  uses the same domain controller and the same TLS mode as Maester's connection: LDAPS on port 636,
  or StartTLS on port 389. It skips the certificate check only when Maester skipped it, and only
  where the platform allows it, as Windows does; on Linux the certificate is always checked.
- The filter `(&(objectCategory=person)(objectClass=user))` alone would miss an account that hides
  its class or its category: Active Directory treats a value that the identity cannot read as
  absent, in the filter too. The search therefore also asks for every account whose `sAMAccountType`
  is that of a user, and, whatever their class, for the accounts in another group than 513, 514 and
  515, for the users and domain controllers in 515, and for the computers in 513 or 514. It does not
  return the ordinary computers a second time. An account that hides its class is a user or a
  computer by its account type (`sAMAccountType`, or the type flags of `userAccountControl`).
- The search binds with no credential, as the identity that runs Maester: on Windows the account
  that runs PowerShell, elsewhere the default Kerberos ticket of the local user. The result names
  that identity (off Windows it names the local user, since the pack cannot read the name of the
  ticket). When Maester was given a credential, the pack cannot use it: it reads as the identity
  that runs Maester, whose read access can differ, and the result says so.

Values of 1000 and above that differ from the default are not reported here: ANSSI-AD-061 reports every modified primary group, so an account found by this test is also found by that one.

The test does not check whether the account is also an explicit member of the group, and it does not
read the members of the groups.

The test does not pass on data it could not read:

- If the read of the computers fails, or returns none (a domain always holds the computer accounts
  of its domain controllers, so an empty answer points to missing read access), the test is skipped.
- If the pack cannot read the users (no read access, no Kerberos ticket, a certificate that is not
  trusted, a domain controller that does not answer), or reads none (a domain always holds user
  accounts), the users are not assessed and the result gives the error or the reason.
- An account whose primary group ID was not read cannot be assessed. A user whose
  `userAccountControl` was not read is still assessed, since the group expected of a user does not
  depend on it; only its enabled state is then unknown. A computer whose `userAccountControl` was
  not read (the collector returns 0 for it) cannot be assessed when its primary group is 515, 516 or
  521, since that value is right for one type and wrong for the others; with any other primary
  group it is reported, whatever its type.
- An account that hides its class and its account type can be a user or a computer. It is reported
  when its primary group is the default of neither, and cannot be assessed when it is 516 or 521.
- When the test finds no account but some accounts or the users were not assessed, it is skipped
  and gives their number, the names of at most ten, and the reason. When it finds one anyway, it
  fails and gives them in the result.
- A search finds every object of a container on which the identity has the List Contents right. In
  List Object mode (third character of `dSHeuristics` is 1, which is not the default), whoever
  controls an object can hide it from an identity without that right, and nothing shows that it is
  missing. When the mode is on, or Maester did not return the configuration that holds it, the test
  does not pass. When `dSHeuristics` returns no value, as by default, a passing result says so: an
  attribute that is not readable looks the same.

Limits, which a passing result states:

- An account that hides its class and also its primary group or its account type from the identity
  can go unnoticed, for example one that denies reading all three.
- Objects in a container whose contents the identity may not list go unnoticed: whoever owns an
  organizational unit can deny that right on it, also outside List Object mode.

Each row of the result table starts with the domain that holds the object, read from its distinguished name. A row without one shows the domain that was scanned.

#### Related links

- [ANSSI Active Directory checkpoints: Accounts with PrimaryGroupID lower than 1000](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_primary_group_id_1000)
- [Microsoft: SAM-Account-Type attribute](https://learn.microsoft.com/windows/win32/adschema/a-samaccounttype)
- [Microsoft: Primary-Group-ID attribute](https://learn.microsoft.com/windows/win32/adschema/a-primarygroupid)
- [Microsoft Defender for Identity: Accounts with non-default Primary Group ID](https://learn.microsoft.com/defender-for-identity/security-posture-assessments/accounts#accounts-with-non-default-primary-group-id)
- [Microsoft: Well-known SIDs](https://learn.microsoft.com/windows/win32/secauthz/well-known-sids)

<!--- Results --->

%TestResult%
