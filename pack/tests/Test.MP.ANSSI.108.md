Inventories `msDS-KeyCredentialLink` entries on privileged accounts and domain controllers to detect **Shadow Credentials** and flags keys whose originating device cannot be verified in single-domain forests. This check is not part of the ANSSI checklist.

#### Why this matters

Adding a public key to an account's `msDS-KeyCredentialLink` attribute allows anyone possessing the corresponding private key to authenticate as that account via Kerberos PKINIT (**Shadow Credentials**). Because key credentials survive password resets, attackers with write access to `msDS-KeyCredentialLink` use them to establish stealthy persistence on privileged accounts and domain controllers.

#### Remediation

1. Investigate each reported key credential using domain controller security event logs and attribute replication metadata (`repadmin /showobjmeta`) to confirm who added it.
2. If unauthorized, remove the entry and treat the account as compromised (rotate its password and audit who holds write permissions on `msDS-KeyCredentialLink`—which other ACL checks in this pack evaluate). If a legitimate Windows Hello for Business (WHfB) or device key is removed, the user or device registers the key again.
   ```powershell
   # Remove a specific DN-Binary value from msDS-KeyCredentialLink
   Set-ADObject -Identity <DN> -Remove @{ 'msDS-KeyCredentialLink' = '<DN-Binary value>' }

   # Or clear all values on a user or computer account
   Set-ADUser -Identity <account> -Clear msDS-KeyCredentialLink
   Set-ADComputer -Identity <computer> -Clear msDS-KeyCredentialLink
   ```

#### Scope and notes

- **Mostly informational listing vs. single finding:** Active Directory stores no property that distinguishes a legitimate key from a planted one with forged metadata, so most entries (domain controller/privileged computer device keys, Entra ID-sourced keys, FIDO/FEK keys, or keys without a device ID) are **listed** for review rather than failed. The check **fails** only on an AD-sourced WHfB key (`source=0`, `usage=1`) on a privileged user whose `DeviceID` (`objectGUID`) does not exist in the domain—and only when this domain is the sole domain in the forest (multi-domain forests list it instead).
- **Strict MS-ADTS 2.2.20 parsing:** Decodes key usage (`1` WHfB, `7` FIDO, `8` FEK), source (`0` AD, other Entra ID), device ID, and creation time (FILETIME for AD, `.NET DateTime` binary format for Entra ID). Any malformed DN-Binary blob, wrong version, missing `KeyUsage`, or repeated entry identifier (which could mask an earlier entry) is marked **not assessed** and prevents a pass.
- **Administrator token verification (`tokenGroups`):** Because an unreadable `msDS-KeyCredentialLink` attribute returns empty results, the check reads `tokenGroups` from `rootDSE` on the bound DC and passes only if the scanning identity holds `BUILTIN\Administrators` (`S-1-5-32-544`), `Domain Admins` (`-512`), or `SYSTEM` (`S-1-5-18`)—note that UAC-filtered local admin tokens are expected to lack these SIDs and skip (expected, not confirmed). Membership is a heuristic, not proof against an explicit `Deny` ACE; the check does not read the object security descriptors.
- **Methodology and lab note:** Uses the privileged group resolution, read-only LDAP queries, and List Object / incomplete-read safeguards in [Methodology](../METHODOLOGY.md). Skips if privileged accounts cannot be listed, the LDAP search fails, a device lookup fails, or—when no finding exists—a value is unassessed, the privileged-account list may be incomplete, List Object mode may hide an object, or `tokenGroups` does not confirm administrator access (a finding still fails). A default Windows Server 2022 or 2025 domain audited by a Domain Admin passes (inferred, not yet confirmed in a lab).

#### References

- [SpecterOps: Shadow Credentials, abusing Key Trust account mapping](https://medium.com/specter-ops-posts/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab)
- [Microsoft Learn: MS-ADTS 2.2.20.2 KEYCREDENTIALLINK_BLOB](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/f3f01e95-6d0c-4fe6-8b43-d585167658fa)
- [Microsoft Learn: MS-ADTS rootDSE attributes (tokenGroups)](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/96f7b086-1ca3-4764-9a08-33f8f7a543db)
- [Microsoft Learn: MS-ADTS tokenGroups](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/01002598-92db-4c59-822e-b22f53168c90)
- [Microsoft Learn: MS-ADTS KEYCREDENTIALLINK_ENTRY identifiers](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/a99409ea-4982-4f72-b7ef-8596013a36c7)
- [Microsoft Learn: Domain-joined device public key authentication](https://learn.microsoft.com/windows-server/security/kerberos/domain-joined-device-public-key-authentication)
- [Microsoft Learn: View the msDS-KeyCredentialLink values of user objects](https://learn.microsoft.com/troubleshoot/windows-server/support-tools/script-to-view-msds-keycredentiallink-attribute-value)
- [Microsoft Learn: How Windows Hello for Business works (key synchronization)](https://learn.microsoft.com/windows/security/identity-protection/hello-for-business/how-it-works#key-synchronization)

<!--- Results --->

%TestResult%
