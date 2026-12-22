This test checks that only privileged principals can write `msDS-KeyCredentialLink` on user and computer accounts.

This check is not part of the ANSSI checklist. It complements `MP.ANSSI.108` (`Test-MtAnssiAdKeyCredentialLink`), which inspects populated `msDS-KeyCredentialLink` values, by auditing the Active Directory permissions that allow non-privileged principals to plant Shadow Credentials.

#### Why this matters

An attacker with write access to `msDS-KeyCredentialLink` on a user or computer account can register a new public key (a "Shadow Credential") and authenticate as that account using Kerberos public-key authentication (PKINIT). The access persists across password changes. Because `msDS-KeyCredentialLink` does not belong to any Active Directory property set, write access comes from `GenericAll`, `WriteDacl`, `WriteOwner`, `GenericWrite`, or a `WriteProperty` ACE targeting `msDS-KeyCredentialLink` (`5b47d60f-6090-40b2-9f37-2a4de88f3063`).

#### Remediation

1. Remove the unauthorized ACEs on the reported domain root, organizational unit, container, or account:
   - Using `dsacls` (removes **all** explicit ACEs for that principal on `<ObjectDN>`, so review existing permissions first; does not fix an `Owner` finding — set the owner back to `Domain Admins` or `BUILTIN\Administrators` instead):
     ```cmd
     dsacls "<ObjectDN>" /R "<DOMAIN\Principal>"
     ```
   - Or using PowerShell (`ActiveDirectory` module) — inspect matching ACEs first, then remove explicit ones and apply with `Set-Acl`:
     ```powershell
     $acl = Get-Acl -Path "AD:\<ObjectDN>"
     $acl.Access | Where-Object { $_.IdentityReference.Value -eq 'DOMAIN\Principal' }
     $acl.Access | Where-Object {
         $_.IdentityReference.Value -eq 'DOMAIN\Principal' -and -not $_.IsInherited
     } | ForEach-Object { $null = $acl.RemoveAccessRule($_) }
     Set-Acl -Path "AD:\<ObjectDN>" -AclObject $acl
     ```
2. Audit membership of `Key Admins` (RID `526`) and `Enterprise Key Admins` (RID `527`), keeping only tier-0/PKI administrators or authorized Entra Connect / AD FS service accounts.
3. Check for already-planted Shadow Credentials with `MP.ANSSI.108` (`Test-MtAnssiAdKeyCredentialLink`) and remove one unauthorized value with `Set-ADObject -Identity <DN> -Remove @{ 'msDS-KeyCredentialLink' = <value> }`. Only use `Set-ADUser -Identity <account> -Clear msDS-KeyCredentialLink` or `Set-ADComputer` if you intend to remove **all** values, including legitimate Windows Hello for Business and device keys.

#### Scope and notes

- **Inheritance roots:** Searches the domain naming context for `domainDNS`, `organizationalUnit`, `container`, and `builtinDomain` objects (excluding `groupPolicyContainer` and `CN=MicrosoftDNS,CN=System`, which hold no accounts) to catch inherited delegations without scanning all leaf accounts.
- **Direct targets:** Reads the permissions of privileged accounts and domain controllers directly.
- **Limits:** Direct ACEs and owners set directly on ordinary (non-privileged) user and computer accounts are not read.
- **Trusted defaults:** Privileged group members (direct, nested, and primary group), `Key Admins` (`526`), `Enterprise Key Admins` (`527`), `SELF` (`S-1-5-10`), `Domain Admins`, `Enterprise Admins`, `Schema Admins`, `Domain Controllers`, `BUILTIN\Administrators`, `SYSTEM`, `Enterprise Domain Controllers`, and the `Account Operators`, `Server Operators`, `Print Operators`, and `Backup Operators` groups are trusted by default.
- **Fail-closed skips:** Skips if required data or `DomainControllers` cannot be read, if `List Object` mode is enabled, if hidden-class objects are found, or if the privileged account list is incomplete and no certain finding exists.

#### References

- [Microsoft Learn: Domain-wide updates (`5b47d60f-6090-40b2-9f37-2a4de88f3063`, `Key Admins` / `Enterprise Key Admins`)](https://learn.microsoft.com/windows-server/identity/ad-ds/deploy/domain-wide-updates#windows-server-2016-domain-wide-updates)
- [Microsoft Learn: Well-known SIDs (`Key Admins` 526, `Enterprise Key Admins` 527)](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-identifiers#well-known-sids)
- [Microsoft Learn: Dual enrollment / `dsacls` on `msDS-KeyCredentialLink`](https://learn.microsoft.com/windows/security/identity-protection/hello-for-business/dual-enrollment#configure-windows-hello-for-business-dual-enrollment)
- [SpecterOps: Shadow Credentials](https://medium.com/specter-ops-posts/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab)

<!--- Results --->

%TestResult%
