This test checks that only privileged principals own or hold dangerous permissions on Active Directory domain controller computer objects (including Read-Only Domain Controllers).

#### Why this matters

An attacker who controls a domain controller's computer object can configure Resource-Based Constrained Delegation (RBCD) via `msDS-AllowedToActOnBehalfOfOtherIdentity`, add Shadow Credentials via `msDS-KeyCredentialLink`, or reset the DC machine account password to compromise the DC and extract every secret in the domain. On a Read-Only Domain Controller (RODC), controlling `managedBy` grants local administrator access to the RODC and access to cached secrets.

#### Remediation

1. Open **Active Directory Users and Computers** (with **View > Advanced Features** enabled) > **Domain Controllers** OU, open **Properties > Security** on each flagged DC, and remove unexpected **Allow** ACEs (or use `dsacls`).
2. If an unprivileged account owns the DC object (commonly because it joined the server to the domain before DC promotion), change the owner back to **Domain Admins**.
3. For RODCs, clear `managedBy` or set it to a privileged group. ANSSI recommends treating any account with rights on DC objects as Tier 0 (`Domain Admins` or `Enterprise Admins`, or a stricter delegated group in an admin forest).

#### Scope and notes

- **Severity levels:** **Critical** (ANSSI level 1) if a non-privileged principal owns the DC object, holds Full Control, `GenericWrite`, WriteDACL, WriteOwner, WriteProperty (all), all extended rights, `ResetPassword`, `userAccountControl` write, RBCD/key-credential write, another right usable without a major prerequisite, or on an RODC is named in or can write `managedBy`; **High** (ANSSI level 2) for secondary rights such as writing `servicePrincipalName`, or on an RODC writing `msDS-RevealOnDemandGroup` or `msDS-NeverRevealGroup`. A passing result is reported at **Critical**.
- **Evaluation details:** Identifies DCs via account flags, site entries, or primary group. Default Computer class permissions allow the object creator to modify account restrictions (including RBCD), so an unprivileged creator is flagged. Inherited `WriteProperty` on group `member` (e.g., from Exchange) has no effect on a computer object and is ignored.
- **Not checked:** The `Domain Controllers` OU itself (`MP.ANSSI.049`) and GPOs applied to DCs (`MP.ANSSI.030`). On RODCs, a hidden `managedBy` attribute is indistinguishable from an unset one.
- **Skipped / not-pass conditions:** Skips if no DCs are returned, if an RODC `managedBy` principal is from another domain/uncollected, or if required directory data/objects are unreadable. Site DC entries without a computer account are not assessed and named. Indeterminate principals due to unreadable group memberships are listed separately (up to 20).
- **Shared mechanics:** Privileged principal resolution, child-domain limits, read-only LDAP fallback, and Exchange group notes are documented in [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Dangerous ACLs expose domain controller objects](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_permissions_dc)
- [Microsoft: Computer class, default security descriptor](https://learn.microsoft.com/windows/win32/adschema/c-computer)
- [Microsoft: MS-ADTS, Read-Only Domain Controller Object](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/73d11ea7-e634-453e-944d-559654cc91c5)
- [Microsoft: Split permissions in Exchange Server](https://learn.microsoft.com/exchange/permissions/split-permissions/split-permissions)

<!--- Results --->

%TestResult%
