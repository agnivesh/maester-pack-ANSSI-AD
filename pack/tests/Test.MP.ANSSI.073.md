Checks that every privileged user and computer account is a member of an enforced **Authentication Policy Silo** (`msDS-AuthNPolicySiloEnforced` = `TRUE`) and is explicitly assigned to that silo (`msDS-AssignedAuthNPolicySilo`).

#### Why this matters

Without **Authentication Policy Silos**, privileged accounts can authenticate from any workstation or server, exposing their credentials and Kerberos TGTs to credential-dumping attacks (such as LSASS extraction) on lower-tier hosts. Enforced silos bind high-value users, computers, and service accounts together and enforce authentication policies that restrict where privileged accounts can sign in and limit TGT lifetimes.

#### Remediation

1. Ensure the domain functional level is at least **Windows Server 2012 R2** (level `6`).
2. Create authentication policies for users, managed service accounts, and computers and an **Authentication Policy Silo** for privileged accounts, grant each account access to the silo, assign the silo to each account, attach the authentication policies to the silo, and enforce the silo after testing in audit mode (a silo protects accounts only through the authentication policies attached to it):
   ```powershell
   Grant-ADAuthenticationPolicySiloAccess -Identity 'Tier0' -Account '<account>'
   Set-ADAccountAuthenticationPolicySilo -Identity '<account>' -AuthenticationPolicySilo 'Tier0'
   Set-ADAuthenticationPolicySilo -Identity 'Tier0' -UserAuthenticationPolicy '<user-policy>' -ServiceAuthenticationPolicy '<service-policy>' -ComputerAuthenticationPolicy '<computer-policy>'
   Set-ADAuthenticationPolicySilo -Identity 'Tier0' -Enforce $true
   ```

#### Scope and notes

- **Silo and assignment checks:** Queries `CN=AuthN Policy Configuration,CN=Services` in the Configuration partition for silos (`msDS-AuthNPolicySiloEnforced`, `msDS-AuthNPolicySiloMembers`, `objectClass`) and `msDS-AssignedAuthNPolicySilo` on every enabled and disabled privileged user and computer account. Reports five specific gaps:
  - `Not in an enforced authentication silo` (no silo lists the account, or no silos exist)
  - `Silo not enforced`
  - `Not assigned to a silo`
  - `Assigned to another silo`
  - `Assigned to a silo that does not protect it` (when no silo is known to list the account; otherwise the check reports `Assigned to another silo` or `Silo not enforced`)
- **Functional level and policy limits:** Does not audit the restrictions inside the underlying authentication policies; a silo protects accounts only through the authentication policy attached to it, so a passing result does not confirm that sign-in or TGT restrictions are configured. If the domain functional level is below Windows Server 2012 R2 (level `6`), both passing and failing results include a warning because silos require level `6` or higher.
- **Unreadable vs. unset attributes and hidden classes:** An account missing `msDS-AssignedAuthNPolicySilo` is inferred to be unassigned only if the same query returned the attribute for at least one other privileged account (otherwise it is unassessed). Note that another account returning the attribute does not prove it is readable on the affected account: a per-account permission restriction can still hide its value and produce a false finding, so verify read permissions on any reported account. Objects under `CN=AuthN Silos` with a hidden `objectClass` or silos missing `msDS-AuthNPolicySiloEnforced`/`msDS-AuthNPolicySiloMembers` prevent assessing affected accounts (unless no enforced silo lists them and all silos are accounted for). Skips if the Configuration NC is unknown or a query fails (e.g., older schema without silos).
- **Methodology:** Uses the privileged group resolution, read-only LDAP fallback, credential caveat, List Object mode, and child-domain/forest-root rules in [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Privileged group members not in an authentication silo](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_silo_priv)
- [Microsoft Learn: Authentication policies and authentication policy silos](https://learn.microsoft.com/windows-server/security/credentials-protection-and-management/authentication-policies-and-authentication-policy-silos)

<!--- Results --->

%TestResult%
