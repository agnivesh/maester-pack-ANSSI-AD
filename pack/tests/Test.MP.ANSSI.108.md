This test lists the key credentials on privileged accounts and domain controllers, and fails for the few that the directory can show to be unknown.

This check is not part of the ANSSI checklist. It was added because a value in `msDS-KeyCredentialLink` lets whoever holds its private key sign in as the account with Kerberos public-key authentication, and keeps working after the password changes. Elad Shamir described this as "Shadow Credentials" in June 2021, and it is often used for persistence on a privileged account.

#### Remediation action

For each value in the result, find out who created it: the event log of the domain controller that handled the change, and the replication metadata of the attribute (`repadmin /showobjmeta`). If nobody can account for it, remove it and treat the account as compromised: change its password, and look for how the attacker got write access to the attribute. The Windows Hello for Business and device keys are written by the system, so removing a legitimate value only means the user or device registers it again.

```powershell
Set-ADUser -Identity <account> -Clear msDS-KeyCredentialLink
```

#### How the test works

The test searches the domain partition for every object that has a value in `msDS-KeyCredentialLink`. It looks at the objects that are privileged accounts (as the other privileged-account tests list them) or domain controllers. Other objects with a value are only counted: Windows Hello for Business and registered devices write the attribute on ordinary accounts.

Each value is a DN-Binary string whose bytes follow MS-ADTS 2.2.20. The pack reads the key usage (1 Windows Hello for Business, 7 FIDO, 8 file encryption key), the source (0 is AD; Microsoft documents Entra ID as the other source), the device ID and the creation time. The result tables show these fields, which is what helps to judge a value. A value that does not follow the specification is never ignored: it is shown as not assessed, and the test does not pass on it.

**Most values are only listed, not judged.** The directory holds no property that separates a legitimate key from a planted one: an attacker writes the same fields. So the test lists what it sees and says so in the result ("N of M key credentials are only listed"). It is a note for most domains, not a verdict.

- **Domain controllers and other privileged computers.** Microsoft documents that domain-joined devices running Windows 10 or Windows Server 2016 and later register a key for their own computer account on a Windows Server 2016 or later domain controller, when Credential Guard or a TPM is available. A domain controller may therefore hold a key, and a domain controller without one is normal. Microsoft documents no property of that key that a planted key could not copy, so every value on a domain controller is listed, never a finding. The result says whether the device ID is the account's own `objectGUID`.
- **Privileged users.** A key from another source than AD (Entra ID), a FIDO or file encryption key, a key with no device ID, and a key with an unknown usage are listed.
- **The one finding.** A privileged user's key made in AD (source 0, usage 1) carries as its device ID the `objectGUID` of the computer that made it (Microsoft's script for reading the attribute). The test looks the devices up in this domain. A device found is listed. A device not found is a finding only when this domain is the only domain of the forest, judged from the cross-references of the configuration partition: then the computer was deleted and the key is left over, or the key was planted. In a forest with several domains, or when the domains cannot be read, the device may be in another domain, and the key is listed. A device of Entra ID carries source other than AD and is listed too. Finding wording: "a key whose device is not known here".

If most of what the test shows in your domain is listed, treat the result as a note. A planted key that copies a real device ID or sets another source cannot be told from a legitimate one by this test.

**Whether the identity can read the attribute.** Microsoft documents who may write `msDS-KeyCredentialLink` (Key Admins, Enterprise Key Admins, the computer itself) and not who may read it. A search returns nothing for an object whose attribute the reader cannot read, so an empty result proves nothing. The test accepts "no value found" only when the identity running Maester is itself one of the privileged accounts of the domain (compared by account name), or when the search returned values of privileged accounts or domain controllers, which shows the identity can read them. Otherwise the test is skipped and says to run the pack as a Domain Admin. A finding still fails.

The test is also skipped when the privileged accounts cannot be listed, when the search fails, when the list of privileged accounts may be incomplete or List Object mode (third character of `dSHeuristics`) may hide an object, when a device lookup fails, and when a value cannot be assessed, and no finding exists. A finding fails the test and gives these doubts.

A default Windows Server 2022 or 2025 domain passes (run as a Domain Admin): privileged users have no key, and a domain controller has none or its own, which is listed. This is inferred from Microsoft's documentation and is not yet confirmed in a lab.

The ACL side (who may write the attribute) is judged by other tests of the pack.

#### Related links

- [SpecterOps: Shadow Credentials, abusing Key Trust account mapping](https://medium.com/specter-ops-posts/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab)
- [Microsoft Learn: MS-ADTS 2.2.20.2 KEYCREDENTIALLINK_BLOB](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/f3f01e95-6d0c-4fe6-8b43-d585167658fa)
- [Microsoft Learn: MS-ADTS KEYCREDENTIALLINK_ENTRY identifiers](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/a99409ea-4982-4f72-b7ef-8596013a36c7)
- [Microsoft Learn: Domain-joined device public key authentication](https://learn.microsoft.com/windows-server/security/kerberos/domain-joined-device-public-key-authentication)
- [Microsoft Learn: View the msDS-KeyCredentialLink values of user objects](https://learn.microsoft.com/troubleshoot/windows-server/support-tools/script-to-view-msds-keycredentiallink-attribute-value)
- [Microsoft Learn: How Windows Hello for Business works (key synchronization)](https://learn.microsoft.com/windows/security/identity-protection/hello-for-business/how-it-works#key-synchronization)

<!--- Results --->

%TestResult%
