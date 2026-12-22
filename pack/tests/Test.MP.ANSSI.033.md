This test checks that only privileged principals own or hold dangerous permissions on privileged groups, their nested groups, and all member accounts.

#### Why this matters

Anyone who can reset a `Domain Admin` password, add members to a privileged group, write `msDS-KeyCredentialLink` (Shadow Credentials), or modify the object's DACL can immediately escalate to full domain compromise, while writing `servicePrincipalName` enables targeted Kerberoasting. These exposures commonly originate from `AdminSDHolder` (`MP.ANSSI.022`), domain controller object ACLs (`MP.ANSSI.023`), or helpdesk delegations on OUs that contain privileged objects.

#### Remediation

1. Remediate any findings on `AdminSDHolder` (`MP.ANSSI.022`) and domain controller objects (`MP.ANSSI.023`) first, as SDProp and DC ACLs account for most privileged-object exposures.
2. Remove remaining unexpected entries from the flagged accounts and groups using **Active Directory Users and Computers** (**Properties > Security**) or `dsacls`.
3. Move privileged accounts into dedicated Tier 0 organizational units outside the scope of helpdesk or server-admin delegations.

#### Scope and notes

- **Severity levels:** **Critical** (ANSSI level 1) if a non-privileged principal owns the object or holds Full Control, WriteDACL, WriteOwner, WriteProperty (all), all extended rights, password reset, group member write, delegation/key-credential write, or another directly abusable right; **High** (ANSSI level 2) for secondary rights such as writing `servicePrincipalName`, `altSecurityIdentities`, or `managedBy`.
- **Evaluation details:** Inspects all ANSSI privileged groups (`Administrators`, `Domain Admins`, `Domain Controllers`, `Schema Admins`, `Enterprise Admins`, `Key Admins`, `Enterprise Key Admins`, `Account/Server/Print/Backup Operators`), nested groups, and all member accounts. Default `AdminSDHolder` permissions (MS-ADTS 6.1.1.5.1) and default DC `Computer` permissions produce no findings. Inherit-only ACEs are ignored on leaf objects; earlier `Deny` ACEs for the same trustee, `Everyone`, or `Authenticated Users` subtract matching rights (deny entries for other groups are not subtracted); conditional allow ACEs are treated as always matching and conditional `Deny` ACEs are ignored; broad well-known trustees (`Everyone`, `Authenticated Users`, `Anonymous Logon`, `Users`, `Guests`, `Domain Users`, `Domain Computers`, etc.) are always reported as findings. Objects are read individually, so execution takes longer in domains with many privileged accounts.
- **Not checked / multi-domain caveat:** Members of privileged groups in other domains are not collected (except recognizing forest-root `Enterprise Admins` by SID `<root-SID>-519`); in a child domain, child DCs do not hold `Enterprise Admins` members, so run the pack against the forest root domain too.
- **Skipped / not-pass conditions:** Skips if no DCs are returned, if List Object mode is enabled or unreadable, if a privileged member hides its `objectClass`, if a site DC entry lacks a computer account, or if required objects/ACLs cannot be read.
- **Shared mechanics:** Privileged principal resolution, List Object mode, read-only LDAP fallback, and Exchange group notes are documented in [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Dangerous ACLs expose members of privileged groups](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_privileged_members_perm)
- [Microsoft: MS-ADTS, AdminSDHolder Object, with its default permissions](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/9909ca0d-caf4-44b3-b089-b25aae13e601)
- [Microsoft: Split permissions in Exchange Server](https://learn.microsoft.com/exchange/permissions/split-permissions/split-permissions)

<!--- Results --->

%TestResult%
