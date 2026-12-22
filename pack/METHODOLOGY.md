# Collection and Scope Methodology

This document explains how the ANSSI Active Directory pack collects directory data, resolves privileged principals, and handles unreadable objects or multi-domain boundaries. Individual check pages link here instead of repeating these details.

## Read-only LDAP fallback

19 of the 100 checks rely solely on the base directory snapshot that Maester collects during `Connect-Maester -Service ActiveDirectory` (via `Get-MtADDomainState`). The remaining 81 checks require attributes and objects that Maester does not collect by default—such as group `member` and `memberOf` lists, object owners and DACLs, ADCS certification authorities and certificate templates, and DNS zones.

For those 81 checks, the pack runs its own **read-only LDAP queries**:

- **No directory changes:** The pack never writes, modifies, or deletes any Active Directory object or attribute.
- **Connection reuse:** Queries use the same domain controller and TLS mode configured on Maester's Active Directory connection. Security descriptor reads request only the owner, group, and DACL (`LDAP_SERVER_SD_FLAGS_OID`), never the SACL.
- **Current process identity (credential caveat):** The pack's LDAP queries bind without passing explicit credentials, so they authenticate as the **identity running PowerShell/Maester**. Any credential passed to `Connect-Maester` (for example, `-ActiveDirectoryCredential`) is **not** used by the pack's own LDAP queries.
  - On a domain-joined Windows host, run PowerShell as the domain account you intend to audit with.
  - On a non-domain-joined host (including Linux or macOS), obtain a Kerberos ticket first (for example, with `kinit`) for an account that can bind to the domain controller.
  - All checks that perform direct LDAP reads record the executing identity in their result output, and most also record the target domain controller and TLS mode.

## Recommended permissions and fail-closed evaluation

For full coverage, run Maester as a member of **Domain Admins** in the target domain (and **Enterprise Admins** or **Domain Admins** of the forest root domain when auditing forest-wide KDS root keys).

You can still run the pack with a standard domain account. All checks are **fail-closed** on **detected** collection gaps—they never report a pass when missing data is detected:

- If required objects or attributes cannot be read, the check **skips** and explains what could not be retrieved.
- If the check finds a confirmed issue despite partial read failures, it **fails** on the confirmed findings and reports how many objects or attributes could not be assessed.
- Silent visibility restrictions (such as containers lacking `List Contents` permission, which omit child objects without returning an LDAP error) can still leave objects unassessed even when a check passes.

By default, an ordinary domain account cannot read several sensitive areas, which will cause the corresponding checks to skip:

- **DPAPI backup key permissions (`MP.ANSSI.025`):** Standard accounts can see `BCKUPKEY*` object names under `CN=System`, but cannot read their security descriptors.
- **KDS root key permissions (`MP.ANSSI.026`):** Security descriptors on `msKds-ProvRootKey` objects in the Configuration partition are readable only by **Enterprise Admins** and **Domain Admins** of the forest root domain.
- **Fine-grained password policies (`MP.ANSSI.050`):** Standard accounts cannot read Password Settings Objects (PSOs) or `msDS-ResultantPSO` for privileged users.

## Privileged group resolution

ACL and account-hygiene checks determine the expected privileged set dynamically rather than relying on localized group names:

1. **ANSSI privileged groups (by SID):** `Administrators`, `Domain Admins`, `Domain Controllers`, `Schema Admins`, `Enterprise Admins`, `Key Admins`, `Enterprise Key Admins`, and the `Account Operators`, `Server Operators`, `Print Operators`, and `Backup Operators` groups.
2. **Windows default principals:** Built-in principals expected in default ACLs—`Local System`, `Enterprise Domain Controllers`, `Principal Self`, `Administrators`, `Domain Admins`, `Domain Controllers`, `Key Admins`, and `Enterprise Key Admins`, plus their forest-root equivalents (resolved via the forest root SID from the domain trust or Configuration cross-reference).
3. **Nested groups, `primaryGroupID`, and `memberOf` cross-check:**
   - The pack reads `member` (with extended DN/SID controls where needed) recursively across nested groups.
   - It queries `primaryGroupID` directly so accounts whose primary group is a privileged group are still discovered even if omitted from `member`.
   - It cross-checks `memberOf` (including up to 20-hop security group chains in child domains against a Global Catalog) to recognize domain accounts holding membership in forest-root `Schema Admins`, `Enterprise Admins`, or `Enterprise Key Admins`.
   - Because `Administrators` and `Domain Admins` are never legitimately empty, an empty `member` attribute on either group is treated as an unreadable attribute rather than an empty group.

When a privileged group hides some or all of its members, or contains an unresolvable SID, any non-default principal whose privilege status cannot be ruled out is listed separately as indeterminate rather than causing a false pass. Well-known broad groups (such as `Everyone`, `Authenticated Users`, `Anonymous Logon`, `Domain Users`, and `Domain Computers`) are always reported as findings.

## Visibility limits and multi-domain forests

- **List Object mode (`dSHeuristics`):** By default, Active Directory requires `List Contents` on the parent container to list child objects. When List Object mode is enabled (`fDoListObject`, 3rd character of `dSHeuristics` = `1`), a reader without `List Contents` on the parent can still see an object only if granted the `List Object` permission on both the parent container and the object itself; otherwise the object is hidden without returning any error. When List Object mode is enabled—or when Maester did not return the Configuration partition—affected checks will not pass. When `dSHeuristics` returns no value (the default), checks note that an unreadable attribute looks identical.
- **Unreadable objects and hidden classes:** Objects that hide their `objectClass` or security descriptor cannot be fully evaluated and are flagged in the check output. Objects residing in containers where the scanning account lacks `List Contents` are silently omitted by Active Directory without an error, so they can remain unassessed even when a check passes.
- **Multi-domain forests:** Each Maester run audits **one domain**. In a multi-domain forest, run the pack against every domain—including the forest root—and review the reports together:
  - In a child domain, `Administrators` includes the forest root's `Enterprise Admins` (`<root-SID>-519`) by default, but child-domain controllers do not hold that group's members.
  - In the forest root domain, members belonging to child domains cannot be resolved across domain boundaries.

## Exchange default shared-permissions note

Under Exchange Server's default **Shared Permissions** model, Exchange grants broad permissions on the domain root (inherited by many directory objects) to `Exchange Trusted Subsystem`, `Exchange Windows Permissions`, `Organization Management`, and `Exchange Servers`.

These groups are **not** ANSSI privileged groups, so ACL checks intentionally report their rights. Attackers have abused these permissions to compromise accounts and, in the 2019 **PrivExchange** attack, take over the domain.

When Exchange groups appear in ACL findings:

1. Ensure the latest **Exchange Cumulative Updates** are installed, as they remove the most dangerous default entries.
2. Evaluate migrating to **Active Directory split permissions**, which removes `Exchange Trusted Subsystem` from `Exchange Windows Permissions` and strips the domain-level ACL entries Exchange adds for its security groups. Test this change carefully first, as Exchange administrators will no longer be able to create or delete AD security principals directly from Exchange tools.
