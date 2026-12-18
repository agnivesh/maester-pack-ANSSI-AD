This test checks that the computer accounts of the domain controllers have the attributes a domain controller has by default.

A domain controller is recognized by a set of attributes: the account type flags of its computer object, and the server object and NTDS Settings object of the configuration partition. Some deviations come from a manual or software-induced misconfiguration. Others can reveal malicious activity, for example a computer account made to look like, or to behave like, a domain controller.

#### What ANSSI says and how it rates the risk

ANSSI warns that domain controllers whose attributes are inconsistent may be misconfigured by hand or by software, or may reveal malicious activity.

ANSSI rates it level 1, and Maester rates it Critical to match: inconsistent attributes on a domain controller can reveal malicious activity or manual tampering, so they are treated with level 1 urgency.

#### Remediation action

Investigate each domain controller listed in the result, then correct the inconsistency.

Writable domain controllers must have the following setup:

- The `userAccountControl` attribute of their computer object has the `SERVER_TRUST_ACCOUNT` and `TRUSTED_FOR_DELEGATION` flags set.
- An object of type `server` exists in the configuration partition and its `serverReference` attribute contains the distinguished name of the computer account.
- The `server` object has a child NTDS Settings object of type `nTDSDSA`.

Read-only domain controllers (RODC) must have the following setup:

- The `userAccountControl` attribute of their computer object has the `PARTIAL_SECRETS_ACCOUNT`, `TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION` and `WORKSTATION_TRUST_ACCOUNT` flags set.
- An object of type `server` exists in the configuration partition and its `serverReference` attribute contains the distinguished name of the computer account.
- The `server` object has a child NTDS Settings object of type `nTDSDSARO`.

Some publishers introduce such deviations when they install their products. Riverbed is a known case.

#### How the test works

The test finds the computer accounts of the domain controllers. An account is one when any of these
signs says so, and the first sign that answers gives its type:

1. The `userAccountControl` value: `PARTIAL_SECRETS_ACCOUNT` makes a read-only domain controller,
   `SERVER_TRUST_ACCOUNT` a writable one. A computer account given one of these flags is found even
   when its primary group is Domain Computers and no domain controller entry points to it.
2. A domain controller entry of the configuration partition (the NTDS Settings object of a server
   object) that points to the account through its server reference. The entry of a read-only domain
   controller is of class `nTDSDSARO`, a subclass of `nTDSDSA`, and its `msDS-isRODC` attribute is
   true.
3. The primary group: Read-only Domain Controllers (521) or Domain Controllers (516). It comes last
   because any administrator can change it; ANSSI-AD-031 and ANSSI-AD-061 report a domain controller
   whose primary group is not the default.

It then checks each account. A writable domain controller must have:

- a `userAccountControl` value with `SERVER_TRUST_ACCOUNT` (0x2000) and `TRUSTED_FOR_DELEGATION`
  (0x80000);
- a writable domain controller entry, a server object with an NTDS Settings object of class
  `nTDSDSA`, that points to the computer account.

A read-only domain controller must have:

- a `userAccountControl` value with `PARTIAL_SECRETS_ACCOUNT` (0x04000000),
  `TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION` (0x01000000) and `WORKSTATION_TRUST_ACCOUNT` (0x1000);
- no writable domain controller entry (class `nTDSDSA` but not `nTDSDSARO`) that points to the
  computer account.

The test fails when at least one check fails. The typical `userAccountControl` value is 532480 (0x82000) for a writable domain controller and 83890176 (0x5001000) for a read-only one. Other bits can differ without failing the test.

Microsoft Entra Kerberos (cloud Kerberos trust) creates a computer account that looks like a read-only domain controller with no server behind it and no entry in the sites. When such a candidate exists alongside other controllers, the pack reads the documented service connection point (`CN=900274c4-b7d2-43c8-90ee-00a9f650e335,CN=AzureAD,CN=System`) and leaves the account out only when its SID matches (never by name), naming it in the result. If the LDAP search fails or the domain or candidate account SID cannot be read, the account is judged as a domain controller and the result says so; if no usable matching connection point is found, it remains judged as a domain controller without a separate note.

What the test does not verify:

- That a read-only domain controller has an entry. A staged read-only domain controller account gets
  its NTDS Settings object only when a server is attached to it and starts, so an account without
  one is not reported.
- The `msDS-Behavior-Version` attribute of the NTDS Settings object, which is not in the collected
  data.
- Domain controllers of other domains of the forest, which have no computer account in the collected data.
- The class of an entry whose `msDS-isRODC` attribute could not be read: the collector reports it as
  writable, so a read-only domain controller in that case fails the test rather than passing it.

The test does not pass on data it could not read:

- If the read of the computers or of the domain controller entries fails, or returns none (a domain
  always holds both, so an empty answer points to missing read access), the test is skipped.
- It is skipped when no domain controller computer account is found.
- A computer account whose `userAccountControl` value was not read (the collector returns 0 for it,
  and every account has an account type flag) could carry a domain controller flag that cannot be
  checked. When the test finds no problem but such accounts exist, it is skipped and gives their
  number. When it finds a problem anyway, it fails and gives their number in the result.

Each row of the result table starts with the domain that holds the object, read from its distinguished name. A row without one shows the domain that was scanned.

In List Object mode (third character of `dSHeuristics` is 1, which is not the default), a domain controller can be hidden from the search without a trace. When the mode is on, or Maester did not return the configuration, so that the mode is unknown, the test does not pass: it is skipped with that reason when it finds nothing wrong. When it finds something, it fails and says so in the result. When `dSHeuristics` returned no value, as by default, the test can still pass, and the result says that the mode could be on.

#### Related links

- [ANSSI Active Directory checkpoints: Domain controllers in an inconsistent state](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_dc_inconsistent_uac)
- [Microsoft: Use the UserAccountControl flags to manipulate user account properties](https://learn.microsoft.com/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)
- [Microsoft: Active Directory replication error 8453, typical userAccountControl values of domain controllers](https://learn.microsoft.com/troubleshoot/windows-server/active-directory/replication-error-8453)
- [Microsoft: NTDS-DSA-RO class, a subclass of NTDS-DSA](https://learn.microsoft.com/windows/win32/adschema/c-ntdsdsaro)
- [Microsoft: MS-ADTS, msDS-isRODC](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/314967d0-e0c6-4c1f-bca1-b3265f781d78)
- [Microsoft: Install a read-only domain controller, staging an RODC account](https://learn.microsoft.com/windows-server/identity/ad-ds/deploy/rodc/install-a-windows-server-2012-active-directory-read-only-domain-controller--rodc---level-200-)

<!--- Results --->

%TestResult%
