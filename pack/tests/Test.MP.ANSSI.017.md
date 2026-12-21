This test checks that the forest functional level is at least Windows Server 2016 (level 7).

#### Why this matters

Active Directory functional levels gate core security capabilities such as AES Kerberos encryption and DFSR SYSVOL replication (2008), AD Recycle Bin (2008 R2), Kerberos claims and compound authentication (2012), Protected Users and authentication policy silos (2012 R2), and enhanced smart card logon and PIM trusts (2016). Running below Windows Server 2016 deprives the forest of these protections.

#### Remediation

Verify application compatibility (such as the Exchange Server supportability matrix), upgrade any legacy domain controllers, raise each domain's functional level, and then raise the forest functional level:

```powershell
Set-ADDomainMode -Identity <domain> -DomainMode Windows2016Domain
Set-ADForestMode -Identity <forest> -ForestMode Windows2016Forest
```

#### Scope and notes

- **Severity mapping:** The test reports overall severity **Critical** in Maester, with per-finding severity based on the forest functional level:
  - **Critical (ANSSI 1):** Below Windows Server 2008 R2 (level 4).
  - **Medium (ANSSI 3):** Below Windows Server 2012 R2 (level 6).
  - **Low (ANSSI 4):** Below Windows Server 2016 (level 7).
- **Pass condition & display:** Passes at level 7 (Windows Server 2016) or higher, including Windows Server 2025. The domain functional level is shown for reference, and the `Domain` column displays the forest root domain.
- **Fail-closed behavior:** Skips if forest data or its functional level is missing.

#### References

- [ANSSI Active Directory checkpoints: Insufficient forest and domains functional levels](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_functional_level)
- [Microsoft Learn: Active Directory Domain Services functional levels](https://learn.microsoft.com/windows-server/identity/ad-ds/active-directory-functional-levels)
- [Microsoft Learn: Raise domain and forest functional levels](https://learn.microsoft.com/windows-server/identity/ad-ds/plan/raise-domain-forest-functional-levels)
- [Microsoft Learn: Exchange Server supportability matrix](https://learn.microsoft.com/exchange/plan-and-deploy/supportability-matrix)

<!--- Results --->

%TestResult%