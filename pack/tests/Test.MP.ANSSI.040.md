This test checks that the domain controllers and read-only domain controllers (RODCs) support only AES for Kerberos.

Domain controllers can use several encryption algorithms for Kerberos tickets: DES, RC4 and AES. DES-CBC-CRC and DES-CBC-MD5 are obsolete and must be disabled. AES (AES128-CTS-HMAC-SHA1-96 and AES256-CTS-HMAC-SHA1-96) has been supported since Windows Server 2008. RC4-HMAC should also be disabled for hardening, at the cost of compatibility with systems older than Windows Vista and Windows Server 2008.

#### Severity levels

In the Maester report the severity of this test is always High, the most severe level it can raise (Maester 3.0 uses the declared severity for the whole test). The Severity column of the results shows the level of each domain controller, and the result carries the most severe level found.

| Finding | ANSSI level | Severity |
| --- | --- | --- |
| DES-CBC-CRC or DES-CBC-MD5 enabled | 2 | High |
| Neither AES128 nor AES256 enabled | 3 | Medium |
| RC4-HMAC enabled | 4 | Low |

#### Remediation action

Configure the encryption types in a Group Policy Object that applies to every domain controller and RODC, such as the Default Domain Controllers Policy, rather than in the local policy of each controller or in the `msDS-SupportedEncryptionTypes` attribute directly. The setting is under `Computer Configuration\Windows Settings\Security Settings\Local Policies\Security Options\Network security: Configure encryption types allowed for Kerberos`:

- ANSSI level 3: enable RC4-HMAC, AES128-CTS-HMAC-SHA1-96, AES256-CTS-HMAC-SHA1-96 and "Future encryption types";
- ANSSI level 4: enable only AES128-CTS-HMAC-SHA1-96, AES256-CTS-HMAC-SHA1-96 and "Future encryption types".

Before removing RC4, check that the domain controllers issue only AES tickets: in events 4768 (TGT requests) and 4769 (service ticket requests) of the Security log of every domain controller, the ticket encryption type should be 0x11 (AES128) or 0x12 (AES256). A domain controller writes its new value to its `msDS-SupportedEncryptionTypes` attribute after the policy applies and it restarts.

#### How the test works

The domain controllers come from the data Maester collects: a computer account is a domain
controller when its `userAccountControl` has `SERVER_TRUST_ACCOUNT` or `PARTIAL_SECRETS_ACCOUNT`,
when a domain controller entry of the configuration partition points to it, or when its primary
group is Domain Controllers (516) or Read-only Domain Controllers (521).

Maester does not collect `msDS-SupportedEncryptionTypes`, so the pack reads it, with
`userAccountControl`, in one read-only LDAP search under the domain naming context, limited to
the computer accounts that have one of those two flags or primary groups. The search uses the
domain controller and the TLS mode of Maester's connection and binds with no credential, as the
identity that runs Maester; the result names that identity. When Maester was given a credential,
the pack cannot use it, and the result says so. Each domain controller is joined to its row by
distinguished name.

For each domain controller the test reports:

- DES enabled: bit 0x1 or 0x2 of `msDS-SupportedEncryptionTypes`, or the `USE_DES_KEY_ONLY` flag
  (0x200000) of `userAccountControl`;
- no AES: neither bit 0x8 nor bit 0x10. A domain controller without a value counts here: the
  domain controller then falls back to the default of the domain, and ANSSI asks for an explicit
  setting. The newer AES types of MS-KILE 2.2.7, AES128-CTS-HMAC-SHA256-128 (0x40) and
  AES256-CTS-HMAC-SHA384-192 (0x80), are not counted as AES: a domain controller that declares
  only those is reported;
- RC4 enabled: bit 0x4.

The attribute is the value each domain controller publishes about itself. The test does not read
the Group Policy setting, the `DefaultDomainSupportedEncTypes` registry value, or the encryption
types the domain controllers actually use in tickets. Only the domain controllers of the domain
that was collected are evaluated.

Microsoft Entra Kerberos (cloud Kerberos trust) creates a computer account that looks like a
read-only domain controller with no server behind it and no entry in the sites. When such a
candidate exists alongside other controllers, the pack reads the documented service connection
point (`CN=900274c4-b7d2-43c8-90ee-00a9f650e335,CN=AzureAD,CN=System`) and leaves the account out
only when its SID matches (never by name), naming it in the result. If the LDAP search fails or
the domain or candidate account SID cannot be read, the account is judged as a domain controller
and the result says so; if no usable matching connection point is found, it remains in scope
without a separate note.

The test does not pass on data it could not read:

- If the read of the computers or the domain controller entries fails or returns none, or no
  domain controller account is found (a domain always has one), the test is skipped.
- If the pack cannot read the attributes, the test is skipped with the error.
- A domain controller whose account the read did not return, whose value is not a number, or whose
  `userAccountControl` was not read cannot be fully assessed. When the test finds nothing but such
  domain controllers exist, it is skipped and gives their number. When it finds a weak algorithm
  anyway, it fails and gives their number in the result, a controller with a finding included:
  the findings may then not be all of them.

In List Object mode (third character of `dSHeuristics` is 1, which is not the default), a domain controller can be hidden from the search without a trace. When the mode is on, or Maester did not return the configuration, so that the mode is unknown, the test does not pass: it is skipped with that reason when it finds nothing wrong. When it finds something, it fails and says so in the result. When `dSHeuristics` returned no value, as by default, the test can still pass, and the result says that the mode could be on.

#### Related links

- [ANSSI Active Directory checkpoints: DC/RODC supported encryption algorithms](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_dc_crypto)
- [Microsoft: Network security: Configure encryption types allowed for Kerberos](https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-configure-encryption-types-allowed-for-kerberos)
- [Microsoft: Detect and remediate RC4 usage in Kerberos](https://learn.microsoft.com/windows-server/security/kerberos/detect-remediate-rc4-kerberos)
- [Microsoft: Use the UserAccountControl flags to manipulate user account properties](https://learn.microsoft.com/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)

<!--- Results --->

%TestResult%
