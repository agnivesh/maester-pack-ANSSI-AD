This test checks that users, computers, managed service accounts, groups, organizational units, and GPOs in the domain are owned by `Domain Admins`, `Enterprise Admins`, `Administrators`, or `SYSTEM`.

#### Why this matters

In Active Directory, an object's owner can always modify its DACL—regardless of existing permissions. Because the creator of an object becomes its owner by default (unless created by a member of `Domain Admins`), helpdesk staff who create users or service accounts that join computers retain permanent implicit control over those objects. An attacker who compromises a non-privileged owner can silently grant themselves Full Control over those objects without modifying any group memberships.

#### Remediation

1. Review each non-privileged owner listed in the results (grouped by owner, highest object count first) to confirm whether that principal should retain control.
2. Reset ownership to **Domain Admins** (`<domain-SID>-512`) in **Active Directory Users and Computers** (**Properties > Security > Advanced > Owner**) or in PowerShell using `Set-Acl` with `SetOwner()`.
3. Establish operational processes to reset object ownership after delegated creation, or perform object creation through administrative automation.

#### Scope and notes

- **Expected owners & exclusions:** Expects `Domain Admins` (`<domain-SID>-512`), `Enterprise Admins` (`<forest-root-SID>-519`), `Administrators` (`S-1-5-32-544`), or `SYSTEM` (`S-1-5-18`). If the forest-root SID cannot be determined, RID `519` owners are marked not assessed rather than accepted or reported. Objects created within the last **7 days** are ignored (objects missing `whenCreated` are still judged). Exchange health mailboxes named `HealthMailbox<32-hex-digits>` directly inside `CN=Monitoring Mailboxes,CN=Microsoft Exchange System Objects` are also excluded; identically named objects elsewhere are judged.
- **Not checked:** Other object classes (such as containers, contacts, or DNS records), explicit ACEs beyond ownership, and objects in other domains of the forest.
- **Skipped / not-pass conditions:** Skips unconditionally if the domain/SID cannot be read, a search fails, or no object's `objectClass` is readable. When List Object mode (`dSHeuristics` 3rd character = `1`) is enabled, the Configuration partition is missing, or objects older than 7 days have unreadable owners, unparseable descriptors, hidden `objectClass` with a non-privileged owner, or RID `519` with an unknown forest-root SID, the check skips **only when no unexpected owner is found**; if a non-privileged owner is found, it **fails** and reports the unassessed count. Windows-hidden default locations (`CN=System` except `CN=Policies`, `CN=NTDS Quotas`, `CN=TPM Devices`, `CN=Infrastructure`, `CN=Keys` itself, and BitLocker recovery objects under computers with unreadable owners) are excluded unless the object has a SID. Containers where `List Contents` is denied cannot be enumerated and are noted.
- **Shared mechanics:** Read-only LDAP fallback and List Object mode details are documented in [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Incorrect object owners](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_owner)
- [Microsoft: MS-ADTS, LDAP_SERVER_SD_FLAGS_OID](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/3888c2b7-35b9-45b7-afeb-b772aa932dd0)
- [Microsoft: Checking Object Visibility (MS-ADTS 5.1.3.3.6)](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/4a7705f7-c61e-4020-86a7-41a44fb233e5)
- [Microsoft: Domain-wide updates, operations 82 and 83 (the Keys container)](https://learn.microsoft.com/windows-server/identity/ad-ds/deploy/domain-wide-updates)

<!--- Results --->

%TestResult%
