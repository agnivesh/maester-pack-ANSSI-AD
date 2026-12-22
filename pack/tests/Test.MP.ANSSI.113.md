This test checks that non-DC computer accounts and broad default groups or well-known principals are not members of privileged Active Directory groups.

This check is not part of the ANSSI checklist. It is grounded in the joint Five Eyes guidance [Detecting and Mitigating Active Directory Compromises](https://www.cisa.gov/resources-tools/resources/detecting-and-mitigating-active-directory-compromises), including `MachineAccountQuota` abuse and Silver Ticket attacks.

#### Why this matters

By default, authenticated users can join up to 10 computer accounts to a domain (`ms-DS-MachineAccountQuota`), and workstations or member servers are managed by broader IT teams or exposed to endpoint compromise. If a non-DC computer account is placed in a privileged group, anyone who compromises that host or controls its account can exercise those privileged rights across the domain.

Adding broad default groups or well-known principals (`Domain Computers`, `Domain Users`, `Domain Guests`, `Guest`, `Users`, `Guests`, `Pre-Windows 2000 Compatible Access`, `Authenticated Users`, `Everyone`, `Anonymous Logon`, `Network`, or `Interactive`) to a privileged group grants privileged access to large numbers of accounts at once, bypassing least-privilege boundaries.

#### Remediation

Inspect the members of the reported privileged group (note that `Privileged through` lists the privileged root group, so nested members may sit in an intermediate group) and remove any non-DC computer account or broad principal that does not belong there:

```powershell
# Inspect direct and nested members of a privileged group
Get-ADGroupMember -Identity 'Domain Admins'
Get-ADGroupMember -Identity 'Backup Operators' -Recursive

# Remove a direct non-DC computer account (note the trailing '$' on computer sAMAccountName)
Remove-ADGroupMember -Identity 'Domain Admins' -Members 'WS01$' -Confirm:$false

# If membership is via primaryGroupID (e.g., 512), reset primaryGroupID to Domain Computers (515)
# for member computers, or Read-only Domain Controllers (521) for RODCs (do not use 515 on RODCs)
Set-ADComputer -Identity 'WS03$' -Replace @{ primaryGroupID = 515 }
Set-ADComputer -Identity 'RODC01$' -Replace @{ primaryGroupID = 521 }

# If membership is nested, remove the account from the intermediate group (e.g., ServerAdmins)
Remove-ADGroupMember -Identity 'ServerAdmins' -Members 'WS02$' -Confirm:$false

# Remove a broad default group by name
Remove-ADGroupMember -Identity 'Administrators' -Members 'Domain Computers' -Confirm:$false

# Remove a Foreign Security Principal (e.g., Authenticated Users S-1-5-11) by SID or DN
Remove-ADGroupMember -Identity 'Account Operators' -Members 'S-1-5-11' -Confirm:$false
```

#### Scope and notes

- **Privileged groups checked:** Evaluates the ANSSI privileged groups present in the scanned domain (`Administrators`, `Account Operators`, `Server Operators`, `Print Operators`, `Backup Operators`, `Domain Admins`, `Domain Controllers`, `Key Admins`, `Enterprise Key Admins`, and in the forest root domain `Schema Admins` and `Enterprise Admins`) across direct membership, nested group membership, and `primaryGroupID`.
- **Domain controller exemption:** Writable domain controllers (`SERVER_TRUST_ACCOUNT` in `userAccountControl`) are exempted. Read-only domain controllers (RODCs) are not exempted if placed in any of these privileged groups, and a computer account without `SERVER_TRUST_ACCOUNT` is not exempted solely because its `primaryGroupID` is `516` or its `NTDS Settings` entry reports `IsReadOnly` as false. Computers with unreadable `userAccountControl` are treated as unassessed.
- **Managed service accounts:** Group (`gMSA`), standalone (`sMSA`), and delegated (`dMSA`) managed service accounts identified via `ServiceAccounts` or `objectClass` are excluded from the non-DC computer check.
- **Broad-SID principals covered:** `Domain Computers` (RID `515`), `Domain Users` (RID `513`), `Domain Guests` (RID `514`), `Guest` (RID `501`, reported as `Broad account` with its real `Enabled` state), `Users` (`S-1-5-32-545`), `Guests` (`S-1-5-32-546`), `Pre-Windows 2000 Compatible Access` (`S-1-5-32-554`), `Authenticated Users` (`S-1-5-11`), `Everyone` (`S-1-1-0`), `Anonymous Logon` (`S-1-5-7`), `Network` (`S-1-5-2`), and `Interactive` (`S-1-5-4`).
- **Single-domain and cross-domain limits:** Each run inspects a single domain. Broad groups or accounts from another domain (such as `root\Domain Users` nested in a child domain's `Administrators`, or `child\Domain Users` nested in root `Enterprise Admins`) are not resolved to a SID unless represented as a Foreign Security Principal, so they are treated as unresolved cross-domain members (preventing a pass) rather than broad-group findings. Run the pack against every domain in the forest.
- **Broad-group deduplication:** When a broad default group such as `Domain Computers` is nested in a privileged group, the broad group itself is reported once rather than listing every member workstation. Non-DC computers that are also members through another path are still reported individually.
- **Disabled computers:** Disabled non-DC computer accounts in privileged groups are still flagged, with their enabled state shown in the `Enabled` column.
- **Fail-closed behavior:** The test fails on confirmed findings and otherwise skips rather than passes when privileged group membership, domain controller data, `userAccountControl`, `objectClass`, or `primaryGroupID` values are incomplete, or when List Object mode (`dSHeuristics`) may hide members.

#### References

- [CISA/ACSC/NSA: Detecting and Mitigating Active Directory Compromises](https://www.cisa.gov/resources-tools/resources/detecting-and-mitigating-active-directory-compromises)
- [Microsoft: userAccountControl flags](https://learn.microsoft.com/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)
- [Microsoft: userAccountControl schema attribute](https://learn.microsoft.com/windows/win32/adschema/a-useraccountcontrol)
- [Microsoft: Security identifiers](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-identifiers)
- [Microsoft: Active Directory security groups](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-groups)
- [Microsoft: Remove-ADGroupMember](https://learn.microsoft.com/powershell/module/activedirectory/remove-adgroupmember)

<!--- Results --->

%TestResult%
