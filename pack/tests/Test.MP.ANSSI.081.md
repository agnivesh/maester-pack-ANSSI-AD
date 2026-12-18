This test checks that no account has an `adminCount` of 0, and that no enabled account has an `adminCount` of 1 without being in a protected group.

ANSSI lists this as a warning, not as a vulnerability. It has two grades: grade 1 for an enabled account with `adminCount` 1 that is in no privileged group, and grade 3 for every account with `adminCount` 0. The result table shows the grade of each account.

When an account joins a group that AdminSDHolder protects, Active Directory sets its `adminCount` to 1, disables the inheritance of its permissions, and copies the permissions of the AdminSDHolder object onto it (SDProp). When the account leaves all these groups, `adminCount` stays at 1 and the inheritance stays disabled. The account may still own objects or hold rights it received while it was privileged. An account with `adminCount` 0 can be one that someone reset to hide this history.

#### Remediation action

For each account in the result:

1. Find out and document why `adminCount` was set, and stop the practice of adding accounts to the most privileged groups for a short time.
2. Find out, if possible, what the account did.
3. If the risk is not accepted, neutralize the account: disable it, remove it from all its groups, give it a random password (the `SMARTCARD_REQUIRED` flag does this), and optionally move it to a dedicated organizational unit.
4. If the risk is accepted, for example after a mistake that lasted a short time, set `adminCount` to 0, document it and keep a list of these accounts. Such an account is reported at grade 3 afterwards, which is what ANSSI intends: the list of accepted accounts stays visible.

Setting `adminCount` to 0 does not restore the inheritance of the permissions of the account. Enable it again on the Security tab of the object (Advanced), or reset the permissions of the object.

#### How the test works

The pack searches the accounts that have an `adminCount` (`(&(objectClass=user)(adminCount=*))`, which includes computers) as the identity that runs Maester, on the domain controller and with the TLS mode of Maester's connection. The result names that identity. The filter is evaluated by the domain controller, so a large domain is not read in full.

- **Grade 3:** every account with `adminCount` 0 is reported, enabled or disabled, privileged or not. A value that is missing is fine and is not reported.
- **Grade 1:** an enabled account with `adminCount` 1 is reported when it is not protected. These are not reported:
  - The privileged accounts of ANSSI: members, direct, nested or through their primary group, of Administrators, Domain Admins, Domain Controllers, Schema Admins, Enterprise Admins, Key Admins, Enterprise Key Admins, Account Operators, Server Operators, Print Operators and Backup Operators, found by SID as in ANSSI-AD-021.
  - The members, direct or nested, of Replicator and Read-only Domain Controllers, and the accounts whose primary group is Read-only Domain Controllers (RID 521, the primary group of every read-only domain controller). AdminSDHolder protects these two groups too (Microsoft, Appendix C), although ANSSI does not list them as privileged. The pack reads them with one search, using the matching rule in chain for the members and `primaryGroupID` for the primary group. Replicator is a built-in group and cannot be a primary group. The matching rule in chain does not follow primary groups, so a group reached only through a primary group of Read-only Domain Controllers is not followed.
  - The krbtgt account (RID 502 of the domain), which AdminSDHolder protects without a group. The krbtgt accounts of read-only domain controllers are always disabled, so the next rule leaves them out; an enabled account that only has a name like theirs is reported.
  - Disabled accounts. ANSSI says "active accounts" for this grade.

An account is not assessed, and never reported, when the list of privileged accounts may be incomplete (the result says why), when Replicator or Read-only Domain Controllers could not be read, when its `userAccountControl` was not returned, or when its `adminCount` is not 0 or 1. When another account is reported, the test fails and gives the number of accounts it could not assess; otherwise it is skipped.

The test is skipped when the privileged accounts cannot be listed, when the search fails, and when nothing is reported but the search returned no account with `adminCount` 1: Administrator and krbtgt always have it, so the identity then probably cannot read the attribute. An account with `adminCount` 0 is still reported in that case, and the result says that the accounts with `adminCount` 1 were not assessed. In List Object mode (third character of `dSHeuristics` is 1), an account can be hidden from the search without a trace. When the mode is on, or Maester did not return the configuration, so that the mode is unknown, the test does not pass: it is skipped with that reason when it finds nothing. When it finds an account, it fails and says so in the result. A restriction that hides `adminCount` from one account only goes unnoticed. In a child domain, the Enterprise Admins of the forest root are not checked from there; run the pack against the root domain too.

A freshly installed domain reports nothing: Administrator, krbtgt and the domain controllers are protected, and an account that was never privileged has no `adminCount`. This is inferred from Microsoft's documentation and is not yet confirmed in a lab. A domain controller that stays in Domain Controllers keeps `adminCount` 1 and is not reported.

#### Related links

- [ANSSI Active Directory checklist: Accounts with the adminCount attribute](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#warning_admincount)
- [Microsoft Learn: Appendix C, Protected Accounts and Groups in Active Directory](https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)
- [Microsoft Learn: Use the UserAccountControl flags to manipulate user account properties](https://learn.microsoft.com/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)

<!--- Results --->

%TestResult%
