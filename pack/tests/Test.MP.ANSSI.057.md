This test checks that every privileged user account is a member of the `Protected Users` security group (RID 525).

#### Why this matters

Members of **Protected Users** receive non-configurable protections against credential theft: NTLM, Digest, CredSSP plaintext caching, and offline cached logons are blocked; DES and RC4 are disabled in favor of AES-only Kerberos; Kerberos TGTs cannot be renewed beyond 4 hours; and accounts cannot be delegated. Leaving privileged users outside this group exposes their NTLM hashes or Kerberos keys to Pass-the-Hash, credential dumping, and delegation abuse.

#### Remediation

Add each listed privileged user account to `Protected Users` (directly or through a nested security group) using Active Directory Users and Computers or PowerShell:

```powershell
Add-ADGroupMember -Identity 'Protected Users' -Members '<sAMAccountName>'
```

Test before broad rollout: `Protected Users` enforces strict restrictions (no NTLM, no DES/RC4, no delegation, 4-hour TGT limit, and no offline cached sign-in) and requires AES keys to exist on the account. Never add service accounts or computer accounts to `Protected Users`.

#### Scope and notes

- **Evaluated accounts:** Enabled and disabled privileged user accounts. Computer accounts are excluded because `Protected Users` is designed for user accounts. Membership is resolved via `member`, nested **security** groups (distribution groups are ignored because they do not enter access tokens), or `primaryGroupID`.
- **Unreadable `Protected Users`:** The group is located by SID (`<domain-SID>-525`). If missing, all privileged users are reported. If `Protected Users` shows no members, privileged users are reported with a note that the group is empty or unreadable. Unfollowable members/groups in `Protected Users`, unreadable nested group types, or groups missing SIDs mark potentially affected users as unassessed rather than failing them.
- **Domain functional level caveat:** When the domain functional level is below Windows Server 2012 R2 (level 6), both passing and failing results include a warning because DC-side enforcement (blocking NTLM, DES/RC4, delegation, and TGT renewal) requires level 6 or higher, while client-side protections still apply on Windows 8.1 / Windows Server 2012 R2 and later hosts.
- **Privileged group resolution & fail-closed behavior:** Resolves ANSSI privileged groups by SID using read-only LDAP fallback (subject to the `Connect-Maester` credential caveat). Child-domain runs cannot enumerate members of forest-root `Enterprise Admins` (run the pack against the forest root domain too). Incomplete group resolution or List Object mode prevents a pass; see [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Privileged accounts outside of the Protected Users group](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_protected_users)
- [Microsoft: Protected Users security group](https://learn.microsoft.com/windows-server/security/credentials-protection-and-management/protected-users-security-group)
- [Microsoft: Guidance about how to configure protected accounts](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/how-to-configure-protected-accounts#protected-users)

<!--- Results --->

%TestResult%
