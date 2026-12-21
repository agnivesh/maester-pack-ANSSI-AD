This test checks that the domain's `adprep /domainprep` revision is not `15`.

#### Why this matters

The Windows Server 2016 `adprep /domainprep` update (revision `15`) granted overly permissive rights on the domain root to the `Key Admins` (RID 526) and `Enterprise Key Admins` (RID 527) groups, creating a direct privilege-escalation path to full domain compromise. Microsoft corrected this in revision `16` (Windows Server version 1709 / Windows Server 2019 and later), limiting `Enterprise Key Admins` to `msDS-KeyCredentialLink` only.

#### Remediation

Run `adprep /forestprep` followed by `adprep /domainprep` from Windows Server 1709, 2019, or later installation media, and verify that `revision` on `CN=ActiveDirectoryUpdate,CN=DomainUpdates,CN=System` reads `16` or higher. Per ANSSI, running `adprep` updates directory permissions without requiring domain controller OS upgrades or functional-level changes.

#### Scope and notes

- **Evaluated attribute:** Reads `revision` on `CN=ActiveDirectoryUpdate,CN=DomainUpdates,CN=System` in the domain naming context. Fails only when `revision` is `15`; passes for `16+` (fixed) and `<15` (predates the Key Admins groups).
- **No ACL inspection:** Follows ANSSI by checking the revision number alone—a revision `15` domain whose domain root ACLs were manually cleaned up still fails, and other domains in the forest are not checked here.
- **Fail-closed behavior:** Uses the pack's read-only LDAP fallback; skips if the search fails, the object is missing, or `revision` is missing or non-numeric. See [Methodology](../METHODOLOGY.md) for LDAP fallback and credential caveat details.

#### References

- [ANSSI Active Directory checkpoints: Bad Active Directory versions](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_adupdate_bad)
- [Microsoft Learn: Domain-wide schema updates](https://learn.microsoft.com/windows-server/identity/ad-ds/deploy/domain-wide-updates)
- [Microsoft Learn: adprep](https://learn.microsoft.com/windows-server/administration/windows-commands/adprep)

<!--- Results --->

%TestResult%