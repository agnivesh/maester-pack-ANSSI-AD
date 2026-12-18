This test checks that privileged accounts and domain controllers hold no key credential that the directory cannot explain.

This check is not part of the ANSSI checklist. It was added because a value in `msDS-KeyCredentialLink` lets whoever holds its private key sign in as the account with Kerberos public-key authentication, and keeps working after the password changes. Elad Shamir described this as "Shadow Credentials" in June 2021, and it is often used for persistence on a privileged account.

#### Remediation action

For each value in the result, find out who created it: the event log of the domain controller that handled the change, and the replication metadata of the attribute (`repadmin /showobjmeta`). If nobody can account for it, remove it and treat the account as compromised: change its password, and look for how the attacker got write access to the attribute. The Windows Hello for Business and device keys are written by the system, so removing a legitimate value only means the user or device registers it again.

```powershell
Set-ADUser -Identity <account> -Clear msDS-KeyCredentialLink
```

#### How the test works

The test searches the domain partition for every object that has a value in `msDS-KeyCredentialLink`. It judges the objects that are privileged accounts (as the other privileged-account tests list them) or domain controllers. Other objects with a value are only counted: Windows Hello for Business and registered devices write the attribute on ordinary accounts.

Each value is a DN-Binary string whose bytes follow MS-ADTS 2.2.20. The pack reads the key usage (1 Windows Hello for Business, 7 FIDO, 8 file encryption key), the source (0 is AD; the specification lists only AD, and Microsoft Entra Connect is documented to write keys from Entra ID), the device ID and the creation time. A value that does not follow the specification is a finding: the pack does not guess at it. The result table shows these fields, which is what helps to judge a value.

What is expected, from Microsoft's documentation:

- **Domain controllers and other computers.** Microsoft documents that domain-joined devices running Windows 10 or Windows Server 2016 and later register a key for their own computer account on a Windows Server 2016 or later domain controller, when Credential Guard or a TPM is available. A domain controller may therefore hold a key. It is expected to be the account's own device key: usage 1, source AD, and a device ID equal to the `objectGUID` of the account (the device ID is documented as the `objectGUID` in AD). Any other value on a domain controller is a finding. A domain controller without a key is normal.
- **Privileged users.** Windows Hello for Business writes a key (hybrid key trust syncs it from Entra ID, on-premises key trust writes it in AD), and so do security keys. A key made in AD whose device ID is the `objectGUID` of a computer of this domain is listed as explained. A key made in AD with no device, or on no computer of this domain, is a finding. A key from another source, and a FIDO or file encryption key, is listed too, but as one the directory cannot check.

The test fails when there is at least one finding. Explained values are shown in a second table, so that a reader can see them. It does not fail for them: a finding that fired on every Windows Hello for Business administrator would be noise.

What this cannot see: an attacker who copies a real device ID or sets another source writes a value that looks like the explained ones. The test catches values that nothing explains, not every shadow credential. It also cannot tell whether the identity running Maester is allowed to read the attribute. A search on an attribute returns nothing for objects whose attribute the identity cannot read, so "no key found" does not prove that none exists. The result says so and names the identity.

The test is skipped, and does not pass, when the privileged accounts cannot be listed, when the search fails, when the list of privileged accounts may be incomplete or List Object mode (third character of `dSHeuristics`) may hide an object, or when the computer that made a key cannot be looked up, and no finding exists. A finding still fails the test and gives these doubts.

A default Windows Server 2022 or 2025 domain passes: privileged users have no key, and a domain controller has none or only its own device key. This is inferred from Microsoft's documentation and is not yet confirmed in a lab.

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
