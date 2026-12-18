This test checks that no account has constrained delegation with protocol transition to a domain controller or to the krbtgt service.

Constrained delegation lets an account authenticate to the Kerberos services listed in its `msDS-AllowedToDelegateTo` attribute with the identity of another user. With protocol transition (the `TRUSTED_TO_AUTH_FOR_DELEGATION` flag, shown as "Use any authentication protocol"), the account does not even need that user to authenticate to it: it can act on behalf of any user or computer at any time. If a listed service is a service of a domain controller or the krbtgt service, an attacker who controls the account can take the privileges of that resource and compromise the forest.

#### Remediation action

For each account in the result, remove from its `msDS-AllowedToDelegateTo` attribute every service principal name (SPN) that names a domain controller or the krbtgt service, on the Delegation tab of the account in the Active Directory Users and Computers console or with PowerShell:

```powershell
Set-ADObject -Identity '<distinguished name>' -Remove @{ 'msDS-AllowedToDelegateTo' = '<SPN>' }
```

If the account needs no protocol transition, also select "Use Kerberos only" on the Delegation tab, which removes the flag.

#### How the test works

The domain controllers come from the data Maester collects: a computer account is a domain
controller when its `userAccountControl` has `SERVER_TRUST_ACCOUNT` or `PARTIAL_SECRETS_ACCOUNT`,
when a domain controller entry of the configuration partition points to it, or when its primary
group is Domain Controllers (516) or Read-only Domain Controllers (521).

Maester does not collect `msDS-AllowedToDelegateTo`, so the pack reads the accounts that have it
with one read-only LDAP search: filter `(msDS-AllowedToDelegateTo=*)` under the domain naming
context, attributes `sAMAccountName`, `objectClass`, `userAccountControl` and
`msDS-AllowedToDelegateTo`. The search uses the domain controller and the TLS mode of Maester's
connection and binds with no credential, as the identity that runs Maester; the result names that
identity. When Maester was given a credential, the pack cannot use it, and the result says so.

Maester's domain controller entries come from the configuration partition, so they list the
controllers of every domain of the forest, but only those of the scanned domain have a computer
account in the collected data. The test also treats the controllers of other domains as privileged
targets: a target is privileged when its host is the DNS name of such an entry, or its short name
(the name of its server object), compared without regard to case as for the controllers of this
domain. The KDC looks a short name up in its own domain first and in the global catalog next, so a
short name that an ordinary computer of the scanned domain also has is not taken as the controller
of another domain. The result table marks a target of this kind as a domain controller of another
domain and names the domain, so that you know which run to look at. The entry of a controller of
this domain whose computer account was not returned is treated the same way, by host name only.

An SPN has the form `service/host[:port][/name]`. As ANSSI's checkpoint states, the services
handled are those of the domain controllers and the krbtgt service: a target is privileged when
its service is `krbtgt`, when its host is the DNS name or the short name of a domain controller or
read-only domain controller of the domain, or the host part of any SPN of a domain controller
account (an alternate name added with `netdom computername /add` is registered only as `HOST/`
SPNs, and the KDC maps `cifs/`, `ldap/`, `http/` and the other service classes of the
`sPNMappings` attribute to `HOST/`, so a delegation to any service on that name reaches the domain
controller), or when the whole target is one of the SPNs of a domain
controller account, as Maester collects them. The last rule catches the targets that name a domain
controller by the GUID of its directory service object, such as `ldap/<guid>._msdcs.<forest>` or the
replication service `E3514235-4B06-11D1-AB04-00C04FC2DCD2/<guid>/<domain>`. All names are compared
without regard to case. An account is
reported when its `userAccountControl` has `TRUSTED_TO_AUTH_FOR_DELEGATION` (0x1000000) and at least
one target is privileged; the result lists only the privileged targets. Disabled accounts are
reported too, since they can be enabled again. ANSSI-AD-008 reports every constrained delegation
to these services, with or without protocol transition.

What the test does not check:

- SPNs that name a domain controller by something that is neither its host name nor a host of
  the SPNs of its account, such as its IP address or a DNS alias not registered on the account.
- The host parts of the SPNs of the krbtgt accounts. Their only SPN by default,
  `kadmin/changepw`, names no server; the krbtgt service itself is matched by its class.
- Targets that name a domain controller of another domain in another way: its IP address, a DNS
  alias that its account registers, or the GUID of its directory service object (the accounts of
  other domains are not in the data). A target in GUID form that no controller of this domain
  holds is counted and can keep the test from passing, see below.
- Accounts of other domains that delegate to a controller: the pack reads the accounts of the
  scanned domain only, and `msDS-AllowedToDelegateTo` is not in the global catalog. Run the pack
  against each domain. The result says so when the forest has controllers of other domains.
- A target in the DNS name of another domain that matches no controller entry is not reported: it
  is an ordinary server of that domain.

The test does not pass on data it could not read:

- A domain controller entry that has no host name cannot be matched by its full host name (its
  short name still is). When an account that may have
  protocol transition has a delegation (one whose `userAccountControl` was read and lacks
  `TRUSTED_TO_AUTH_FOR_DELEGATION` cannot) and the test finds nothing, it is skipped and gives their number; when it finds one
  anyway, it fails and gives their number.
- A target in GUID form (`ldap/<guid>._msdcs.<forest>` or the replication service) that no
  controller account of this domain holds may name a controller of another domain, whose GUID
  the pack does not read. When the forest has a controller entry without a computer account among
  those read (a controller of another domain, or one of this domain whose account was not
  returned), or an entry without host name, the test treats the target as not assessed in the
  same way. Only when every entry belongs to an account that was read is the target ignored: it
  can then only be a controller that no longer exists.
- If the read of the computers or the domain controller entries fails or returns none, or no
  domain controller account is found (a domain always has one), the test is skipped.
- If the pack cannot read the delegations, the test is skipped with the error. An identity that
  cannot read `msDS-AllowedToDelegateTo` sees no delegation: Active Directory treats a value the
  identity cannot read as absent, both in the filter and in the returned attributes, so the account
  is not returned and the test cannot tell this from a compliant domain. The result names the
  identity that read.
- An account that the search returns without `msDS-AllowedToDelegateTo` values cannot be
  assessed, unless its `userAccountControl` was read and lacks `TRUSTED_TO_AUTH_FOR_DELEGATION`:
  it then has no protocol transition, whatever its targets are. When the test finds nothing but
  such accounts exist, it is skipped and gives their number. When it finds one anyway, it fails
  and gives their number in the result.
- An account that delegates to a privileged service but whose `userAccountControl` was not read
  cannot be assessed. When the test finds nothing but such accounts exist, it is skipped and gives
  their number. When it finds one anyway, it fails and gives their number in the result.
- A search finds every object of a container on which the identity has the List Contents right. In
  List Object mode (third character of `dSHeuristics` is 1, which is not the default), whoever
  controls an object can hide it from an identity without that right, and nothing shows that it is
  missing. When the mode is on, or Maester did not return the configuration that holds it, the test
  does not pass. When `dSHeuristics` returns no value, as by default, the result says so: an
  attribute that is not readable looks the same.

Objects in a container whose contents the identity may not list go unnoticed: whoever owns an
organizational unit can deny that right on it, also outside List Object mode. The result states this.

#### Related links

- [ANSSI Active Directory checkpoints: Constrained delegation with protocol transition to a privileged service](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_delegation_t2a4d)
- [Microsoft: Access checks on search (MS-ADTS 3.1.1.4.3)](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/8271b44d-a755-4872-a762-1ac57152099d)
- [Microsoft: Checking Object Visibility (MS-ADTS 5.1.3.3.6)](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/4a7705f7-c61e-4020-86a7-41a44fb233e5)
- [Microsoft: sPNMappings attribute](https://learn.microsoft.com/windows/win32/adschema/a-spnmappings)
- [Microsoft: Kerberos constrained delegation overview](https://learn.microsoft.com/windows-server/security/kerberos/kerberos-constrained-delegation-overview)
- [Microsoft: Use the UserAccountControl flags to manipulate user account properties](https://learn.microsoft.com/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)
- [Microsoft Defender for Identity: Unsecure Kerberos delegation](https://learn.microsoft.com/defender-for-identity/security-posture-assessments/accounts#unsecure-kerberos-delegation)

<!--- Results --->

%TestResult%
