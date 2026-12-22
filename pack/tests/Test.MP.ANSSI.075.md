This test checks that standard authenticated users cannot join computers to the domain by ensuring `ms-DS-MachineAccountQuota` on the domain root is `0` or less.

#### Why this matters

By default, `ms-DS-MachineAccountQuota` allows any authenticated user to join up to 10 computer accounts to the domain. Because the creating user owns those computer objects and holds full control over them, attackers can create rogue machine accounts to abuse Kerberos delegation, RBCD, or vulnerabilities such as CVE-2021-42287 (noPac) to elevate privileges.

#### Remediation

Delegate computer-creation rights on a dedicated OU to the specific accounts or groups that need to join machines, then set `ms-DS-MachineAccountQuota` to `0`:

```powershell
Set-ADDomain -Identity <domain> -Replace @{"ms-DS-MachineAccountQuota" = "0"}
```

#### Scope and notes

- **Evaluated attribute:** Reads `ms-DS-MachineAccountQuota` on the domain root object. Fails when greater than `0`; passes at `0` or any negative value (which also disables quota-based joins).
- **Fail-closed behavior:** Skips if the domain object is missing or the attribute has no integer value—an unset attribute cannot be distinguished from an unreadable one, so the test does not assume the default of `10`.

#### References

- [ANSSI Active Directory checkpoints: Unrestricted domain join](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_user_accounts_machineaccountquota)
- [Microsoft Learn: Set-ADDomain](https://learn.microsoft.com/powershell/module/activedirectory/set-addomain)

<!--- Results --->

%TestResult%