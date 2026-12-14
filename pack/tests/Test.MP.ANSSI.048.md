This test looks for managed service accounts whose password has not been renewed for more than 90 days.

Group managed service accounts (gMSA) and standalone managed service accounts (MSA) exist so that nobody has to manage a service password: Windows generates it and replaces it on its own, every 30 days unless another interval was chosen when a gMSA was created. A password that has stayed the same for three months therefore means the automatic renewal is not happening. That can be a configuration problem on the host of the account, and it can also be a sign that someone tampered with the account, so the cause should always be found. A secret that never changes also stays useful to anyone who has obtained it.

#### Remediation action

For each account in the result, find out why its password stopped changing:

- For a standalone MSA, the host it is installed on renews the password. On that host, the "Domain member: Disable machine account password changes" policy should be disabled (registry value `DisablePasswordChange` absent or 0) and "Domain member: Maximum machine account password age" should keep its default of 30 days (`MaximumPasswordAge`), as ANSSI recommends. Check that no GPO overrides them.
- For a gMSA, check its rotation interval (`msDS-ManagedPasswordInterval`). The interval can only be set when the account is created; a gMSA that needs a shorter interval has to be recreated.
- Remove accounts that are no longer used.

If no harmless cause turns up, treat the account as possibly compromised.

#### How the test works

Managed service accounts are objects of the computer class. Maester's collector does not return
`objectClass` for computers and its `ServiceAccounts` category lists only group managed service
accounts (gMSAs). To cover all managed service accounts, the test runs its own LDAP search over the
domain naming context, as the identity running Maester, for group (`msDS-GroupManagedServiceAccount`),
standalone (`msDS-ManagedServiceAccount`), and delegated (`msDS-DelegatedManagedServiceAccount`,
Windows Server 2025) managed service accounts. It judges the union of Maester's accounts and those
returned by the search, reporting every enabled one whose password was last set more than 90 days
ago or was never set. For gMSAs and accounts with hidden classes, the result names accounts found by only one source.

To catch accounts that hide their `objectClass` from the reader, the search also matches
`msDS-ManagedPasswordInterval=*` (present on gMSAs and dMSAs) and `msDS-HostServiceAccountBL=*`
(present on a standalone MSA installed on a host). Such an account is still judged and shown with
type `Unknown`. A standalone MSA that was never installed on a host and hides its `objectClass`, an
account that hides all of these attributes, a dMSA hidden from ordinary readers by its default
security descriptor, and accounts hidden by missing `List Contents` in default mode or missing `List Object` rights on the object and its container in List Object mode
cannot be seen by the search.

A gMSA gets a new password date when a domain controller computes its next password, which happens
when a host retrieves the password after the interval has ended. A gMSA that no host retrieves any
more keeps its old date and is reported.

Disabled accounts are ignored. A gMSA created with an interval longer than 90 days is reported even
though it follows its own setting. The test does not read the host settings or the rotation
interval; it only looks at the password date. When no managed service account is found by either
source and no gap prevents a pass, the test passes and says so.

Each row of the result table starts with the domain that holds the object, read from its distinguished name. A row without one shows the domain that was scanned.

The test is skipped when the `Computers` or `ServiceAccounts` category could not be read, or when
no computer was collected: a domain always has the computer accounts of its domain controllers.
Three gaps prevent a pass without suppressing real findings (when another account is stale, the
test fails and reports the gap; otherwise it is skipped):

- An account whose `userAccountControl` was not read, or an enabled account whose `pwdLastSet` was
  not read.
- A failed LDAP search by the pack (standalone and delegated managed service accounts could not be
  searched).
- List Object mode (`dSHeuristics` third character set to `1`), or a missing `Configuration`
  category so List Object mode cannot be checked, because LDAP searches can miss objects without a
  trace.

#### Related links

- [ANSSI Active Directory checkpoints: Managed service accounts with passwords unchanged for more than 90 days](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_password_change_msa_no_change_90)
- [Microsoft: Service accounts](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-service-accounts)
- [Microsoft: ms-DS-ManagedPasswordInterval attribute](https://learn.microsoft.com/windows/win32/adschema/a-msds-managedpasswordinterval)
- [Microsoft: How to disable automatic machine account password changes](https://learn.microsoft.com/troubleshoot/windows-server/windows-security/disable-machine-account-password)

<!--- Results --->

%TestResult%
