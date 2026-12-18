This test checks that no account other than a domain controller is trusted for unconstrained Kerberos delegation.

Unconstrained delegation lets an account authenticate to any Kerberos service on behalf of any user who has authenticated to that account. The account receives a copy of the ticket-granting ticket of each user that connects to it. An attacker who controls such an account can impersonate those users, including administrators, elevate privileges and compromise the forest. By default, unconstrained delegation is only granted to domain controllers and must not be granted to any other account.

#### Remediation action

For every account listed in the result, remove the `TRUSTED_FOR_DELEGATION` flag from its `userAccountControl` attribute. This can be done with the Delegation tab of the Active Directory Users and Computers console, by selecting `Do not trust this computer for delegation` or `Trust this computer for delegation to specified services only`.

If Kerberos delegation is really required, use constrained delegation, or resource-based constrained delegation, which restricts the services an account can reach.

#### How the test works

The test reads the user and computer accounts and looks for the `TRUSTED_FOR_DELEGATION` flag
(0x80000) of the `userAccountControl` attribute. It reports disabled accounts too: ANSSI's
checkpoint does not exclude them, and a disabled account keeps the flag when it is enabled again.
The result table shows whether each account is enabled, or `Unknown` when its enabled state was not
read; that state does not change the verdict.

It ignores only the writable domain controllers: unconstrained delegation is their default, with a
typical `userAccountControl` of 0x82000. A computer is one when its `userAccountControl` has the
`SERVER_TRUST_ACCOUNT` flag (0x2000) and a writable domain controller entry of the configuration
partition (an NTDS Settings object of class `nTDSDSA`, not `nTDSDSARO`) points to it through its
server reference. These accounts are reported:

- A read-only domain controller with the flag. Its typical `userAccountControl` is 0x5001000,
  without `TRUSTED_FOR_DELEGATION`, and a domain controller refuses to set both flags on one
  account.
- A computer that only claims to be a domain controller: the `SERVER_TRUST_ACCOUNT` flag without a
  writable entry, or the Domain Controllers primary group or a writable entry without the flag.
  ANSSI-AD-006 reports the inconsistency itself.

The test fails when at least one other account has the flag. Constrained delegation, the `TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION` flag and resource-based constrained delegation are not unconstrained delegation and are not reported.

Only the accounts of the domain that was collected are evaluated. Each row of the result table
starts with the domain that holds the object, read from its distinguished name. A row without one
shows the domain that was scanned.

The test does not pass on data it could not read:

- If the read of the users, computers or domain controller entries fails, or returns none (a domain
  always holds all three, so an empty answer points to missing read access), the test is skipped.
- An account whose delegation flag was not read (the collector leaves it empty when it cannot read
  `userAccountControl`) cannot be assessed. When the test finds no account but such accounts exist,
  it is skipped and gives their number. When it finds an account anyway, it fails and gives their
  number in the result.

In List Object mode (third character of `dSHeuristics` is 1, which is not the default), an account can be hidden from the search without a trace. When the mode is on, or Maester did not return the configuration, so that the mode is unknown, the test does not pass: it is skipped with that reason when it finds nothing wrong. When it finds something, it fails and says so in the result. When `dSHeuristics` returned no value, as by default, the test can still pass, and the result says that the mode could be on.

#### Related links

- [ANSSI Active Directory checkpoints: Unconstrained authentication delegation](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_delegation_t4d)
- [Microsoft Defender for Identity: Unsecure Kerberos delegation](https://learn.microsoft.com/defender-for-identity/security-posture-assessments/accounts#unsecure-kerberos-delegation)
- [Microsoft: Kerberos constrained delegation overview](https://learn.microsoft.com/windows-server/security/kerberos/kerberos-constrained-delegation-overview)
- [Microsoft: Use the UserAccountControl flags to manipulate user account properties](https://learn.microsoft.com/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)
- [Microsoft: Active Directory replication error 8453, typical userAccountControl values of writable and read-only domain controllers](https://learn.microsoft.com/troubleshoot/windows-server/active-directory/replication-error-8453)
- [Microsoft: MS-SAMR, userAccountControl](https://learn.microsoft.com/openspecs/windows_protocols/ms-samr/a2ad3e15-b839-49dc-9fa2-ee81b85bdcb1)
- [Microsoft: MS-ADTS, msDS-isRODC](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/314967d0-e0c6-4c1f-bca1-b3265f781d78)

<!--- Results --->

%TestResult%
