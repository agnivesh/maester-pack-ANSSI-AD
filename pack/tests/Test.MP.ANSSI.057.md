This test checks that every user account used as a Kerberos service account declares support for AES encryption.

An account with a `servicePrincipalName` attribute can receive Kerberos service tickets, encrypted with a key derived from its password. Its `msDS-SupportedEncryptionTypes` attribute tells the domain controllers which encryption algorithms the service supports. When the attribute is not set, the domain controllers use their own default, which allowed RC4 tickets until the April 2026 updates and still does where an administrator set it so. Any authenticated user can request a ticket for the service and try to crack the password of the account offline (Kerberoasting), and an RC4 ticket is much faster to crack than an AES one.

A Windows computer updates the attribute of its own account, so computer accounts are not concerned. A user account used as a service account must be set by hand.

#### Remediation action

For each account in the result, declare AES128 and AES256, either by setting `msDS-SupportedEncryptionTypes` to 24 (0x18, AES only) or 28 (0x1C, RC4 and AES), or in Active Directory Users and Computers, on the Account tab, by selecting "This account supports Kerberos AES 128 bit encryption" and "This account supports Kerberos AES 256 bit encryption":

```powershell
Set-ADUser -Identity <account> -KerberosEncryptionType AES128, AES256
```

Then change the password of the account, so that its AES keys are generated if it predates AES support, and upgrade the software that cannot use AES.

What a domain controller assumes for an account without a value comes from its `DefaultDomainSupportedEncTypes` registry value. When that registry value is not set either, the default depends on the updates installed on the domain controller:

- from the November 2022 updates (KB5021131) until the April 2026 updates, 0x27: DES, RC4 and AES
  session keys. AES protects the session key only; the service ticket can still be encrypted with
  RC4 and cracked offline;
- since the April 2026 updates (CVE-2026-20833), 0x18: AES128 and AES256 only. An administrator
  could still go back to the earlier behavior until the July 2026 updates, which leave enforcement
  as the only mode.

A registry value that an administrator set still applies after these updates. If a service cannot use AES yet, allow RC4 as a temporary exception, on the account of that service only: Microsoft warns that this leaves it open to CVE-2026-20833, and an RC4 default on the domain controllers would expose every account without a value. The test still reports an account that allows RC4 without AES. ANSSI recommends an explicit value on each account; its tickets then do not depend on the updates or the registry of each domain controller.

#### How the test works

Maester does not collect `msDS-SupportedEncryptionTypes`, so the pack reads the user accounts
that have a service principal name with one read-only LDAP search: filter
`(servicePrincipalName=*)` under the domain naming context, attributes `objectClass`,
`sAMAccountName`, `servicePrincipalName`, `msDS-SupportedEncryptionTypes`, `userAccountControl` and
`msDS-SecondaryKrbTgtNumber`. It returns the computer accounts too, and the test leaves them out
afterwards. A filter on the class would miss an account that hides its class: Active Directory
treats a value the identity cannot read as absent, in the filter too. The search uses the domain controller and the
TLS mode of Maester's connection and binds with no credential, as the identity that runs Maester;
the result names that identity. When Maester was given a credential, the pack cannot use it, and the
result says so.

An account is reported when neither AES128 (0x8) nor AES256 (0x10) is set, including when the
attribute is not set or is 0. Disabled accounts are reported too, since a service account can be
enabled again; the result shows the enabled state, which is empty when `userAccountControl` was
not read. The newer AES types of MS-KILE 2.2.7, AES128-CTS-HMAC-SHA256-128 (0x40) and
AES256-CTS-HMAC-SHA384-192 (0x80), are not counted as AES: an account that declares only those is
reported.

Not evaluated:

- computer accounts, including managed service accounts and group managed service accounts, which
  are computer objects;
- the `krbtgt` account of the domain and the krbtgt accounts of read-only domain controllers, which
  belong to the key distribution center rather than to a service. An account is that of a read-only
  domain controller when its name is `krbtgt_` followed by a number and its
  `msDS-SecondaryKrbTgtNumber`, which only the system can write, has a value. Any other account
  whose name starts with `krbtgt_` is evaluated. The `krbtgt` account has the service principal
  name `kadmin/changepw`.

The test does not check the encryption types the domain controllers actually use, the
`DefaultDomainSupportedEncTypes` registry value, or whether the AES keys of the account exist.

The test does not pass on data it could not read:

- If Maester did not return the domain, or the pack cannot read the accounts, the test is skipped
  with the reason.
- If the read returns no account at all, the test is skipped: the `krbtgt` account always has a
  service principal name, so an empty answer points to missing read access.
- An identity that cannot read `msDS-SupportedEncryptionTypes` sees it as not set: the accounts are
  reported, the test does not pass.
- An identity that cannot read `msDS-SecondaryKrbTgtNumber` sees the krbtgt account of a read-only
  domain controller as an ordinary account: if it has a service principal name and does not declare
  AES, it is reported.
- A value that is not a number cannot be assessed. When the test finds nothing but such accounts
  exist, it is skipped and gives their number. When it finds an account anyway, it fails and gives
  their number in the result.

- An account that hides its class may be a user account. When it does not declare AES either, it is
  counted, not judged: the test is skipped when it finds nothing else. By default every
  authenticated user can read the class and the service principal names of the accounts, so a
  default installation has none.
- A search finds every object of a container on which the identity has the List Contents right. In
  List Object mode (third character of `dSHeuristics` is 1, which is not the default), whoever
  controls an object can hide it from an identity without that right, and nothing shows that it is
  missing. When the mode is on, or Maester did not return the configuration that holds it, the test
  does not pass. When `dSHeuristics` returns no value, as
  by default, the result says so: an attribute that is not readable looks the same.

Limit: an account whose `servicePrincipalName` the identity cannot read is not found, and nothing
shows that it is missing. The passing result states this.

Objects in a container whose contents the identity may not list go unnoticed: whoever owns an
organizational unit can deny that right on it, also outside List Object mode. The result states this.

#### Related links

- [ANSSI Active Directory checkpoints: Service accounts supported encryption algorithms](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_kerberos_properties_encryption)
- [Microsoft: Access checks on search (MS-ADTS 3.1.1.4.3)](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/8271b44d-a755-4872-a762-1ac57152099d)
- [Microsoft: Checking Object Visibility (MS-ADTS 5.1.3.3.6)](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/4a7705f7-c61e-4020-86a7-41a44fb233e5)
- [Microsoft: krbtgt_##### accounts of read-only domain controllers](https://learn.microsoft.com/troubleshoot/windows-server/windows-security/kdc-service-on-rodc-cant-start-error-1450)
- [Microsoft: ms-DS-Secondary-KrbTgt-Number attribute](https://learn.microsoft.com/windows/win32/adschema/a-msds-secondarykrbtgtnumber)
- [Microsoft: KB5021131, how to manage the Kerberos protocol changes related to CVE-2022-37966](https://support.microsoft.com/topic/kb5021131-how-to-manage-the-kerberos-protocol-changes-related-to-cve-2022-37966-fd837ac3-cdec-4e76-a6ec-86e67501407d)
- [Microsoft: Kerberos protocol registry entries and KDC configuration keys in Windows](https://learn.microsoft.com/troubleshoot/windows-server/windows-security/kerberos-protocol-registry-kdc-configuration-keys)
- [Microsoft: How to manage Kerberos KDC usage of RC4 for service account ticket issuance changes related to CVE-2026-20833](https://support.microsoft.com/topic/how-to-manage-kerberos-kdc-usage-of-rc4-for-service-account-ticket-issuance-changes-related-to-cve-2026-20833-1ebcda33-720a-4da8-93c1-b0496e1910dc)
- [Microsoft: Detect and remediate RC4 usage in Kerberos](https://learn.microsoft.com/windows-server/security/kerberos/detect-remediate-rc4-kerberos)
- [Microsoft Defender for Identity: Weak cipher usage](https://learn.microsoft.com/defender-for-identity/security-posture-assessments/accounts)

<!--- Results --->

%TestResult%
