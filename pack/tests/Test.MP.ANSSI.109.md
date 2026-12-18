This test checks that the attributes in which LAPS stores local administrator passwords are confidential in the schema.

This check is not part of the ANSSI checklist. It was added because, when the confidential bit is missing, any account that can read a computer object can read the LAPS attributes of that computer. For a clear-text attribute that is the local administrator password itself, which gives administrator rights on it and often on many others that share the same weakness. For an encrypted attribute it is the encrypted data only. Microsoft documents the bit as part of the schema of Windows LAPS.

#### Remediation action

Set the confidential bit again on each attribute in the result. The value Microsoft documents for the Windows LAPS password attributes is `904` (`fRODCFilteredAttribute`, `fNEVERVALUEAUDIT`, `fCONFIDENTIAL` and `fPRESERVEONDELETE`), so keep the other bits and add `0x80`. A change of the schema needs the Schema Admins group and the schema master, and replicates to every domain controller of the forest: test it first.

Then find out why the bit was cleared, and check who has read the computer objects since.

#### How the test works

The test reads the schema partition for these attributes:

- `msLAPS-Password` (Windows LAPS, clear text) and `ms-Mcs-AdmPwd` (older Microsoft LAPS, clear text)
- `msLAPS-EncryptedPassword`, `msLAPS-EncryptedPasswordHistory`, `msLAPS-EncryptedDSRMPassword` and `msLAPS-EncryptedDSRMPasswordHistory` (Windows LAPS, encrypted)

It fails when one of them that exists has no `0x80` in `searchFlags`. Only attributes that exist are judged. `msLAPS-CurrentPasswordVersion` and the expiration times hold no password and are not read.

What the bit means: with it, reading the value needs the extended right "Control access" on the object, and not only read access to the attribute. Without it, ordinary read access to the computer object is enough. For the encrypted attributes the password is encrypted for an authorized decryptor, so a reader without the bit gets encrypted data, not the password. This is a weaker exposure, but the bit is still part of the documented default. The result says which kind of attribute is exposed.

An attribute whose `searchFlags` was not returned, or is not a number, is not assessed and never counts as a pass. A `systemFlags` that was not returned counts as 0, because attributes added by schema extension often have none.

Base schema attributes (`systemFlags` has `0x10`) need two readings. Microsoft's Search-Flags page says for the value 128: "Mark attribute as confidential. Ignored for base schema attributes (systemFlags=0x10)." So the directory may ignore the bit there. That page lists the schemas up to Windows Server 2012, which had no Windows LAPS attributes, and MS-ADTS 3.1.1.4.4 describes the bit without such an exception. How a Windows Server 2025 domain controller treats the LAPS attributes of its own schema, if it ships any as base attributes, is not confirmed. If the directory ignores the bit, a base attribute is exposed with or without it. If it honours the bit, the attribute is exposed without it and protected with it. So:

- **Without the bit, it is a finding in both readings.** The result says that it is a base schema attribute, where an administrator cannot set the bit.
- **With the bit, it is not assessed**, and the test is skipped when nothing else is exposed. The Search-Flags page says the bit is ignored, but it does not cover the schema of Windows Server 2025, so the check does not pass on it.

The documentation gives the Windows LAPS password attributes as schema extensions that `Update-LapsADSchema` adds, and names only `msLAPS-CurrentPasswordVersion`, which holds no password, as part of the Windows Server 2025 schema. So the password attributes are not expected to be base attributes. A forest in which Microsoft ships them as base attributes would be skipped, when they carry the bit, until a lab confirms how the directory treats them. This stays open.

The test passes, and the result says so, when the schema was read and has none of these attributes (LAPS is not installed). It is skipped when the schema partition or the attributes could not be read. It is also skipped when List Object mode (third character of `dSHeuristics`) may hide a schema object and no exposed attribute was found, because a hidden attribute cannot be told from an absent one. A found attribute still fails the test and the result gives this doubt.

The test does not check who holds the extended right to read these attributes on the organizational units: Windows LAPS comes with `Find-LapsADExtendedRights` for that.

The pack reads as the identity that runs Maester and the result names it.

Severity: High when a clear-text attribute (`msLAPS-Password`, `ms-Mcs-AdmPwd`) lacks the bit, because a reader then gets the local administrator password itself. Medium when only encrypted attributes lack it, because a reader gets encrypted data. The check itself is rated High, and the result lowers it to Medium in the second case.

A default Windows Server 2022 or 2025 forest passes: without a LAPS schema extension there is no attribute, and the Microsoft cmdlets create the attributes with `904`. This is inferred from the documentation and is not yet confirmed in a lab.

#### Related links

- [Microsoft Learn: Windows LAPS schema extensions reference](https://learn.microsoft.com/windows-server/identity/laps/laps-technical-reference)
- [Microsoft Learn: Mark an attribute as confidential (base schema attributes)](https://learn.microsoft.com/troubleshoot/windows-server/windows-security/mark-attribute-as-confidential)
- [Microsoft Learn: MS-ADTS 3.1.1.4.4 Extended Access Checks](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/e6685d31-5d87-42d0-8a5f-e55d337f47cd)
- [Microsoft Learn: Search-Flags attribute](https://learn.microsoft.com/windows/win32/adschema/a-searchflags)
- [Microsoft Learn: Get started with Windows LAPS and Windows Server Active Directory](https://learn.microsoft.com/windows-server/identity/laps/laps-scenarios-windows-server-active-directory)

<!--- Results --->

%TestResult%
