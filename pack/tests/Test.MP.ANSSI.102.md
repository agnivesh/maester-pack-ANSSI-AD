Checks that no user or computer account has constrained delegation (`msDS-AllowedToDelegateTo`) pointing to a service principal name (SPN) that no account in the domain holds. This check is not part of the ANSSI checklist.

#### Why this matters

If an entry in `msDS-AllowedToDelegateTo` references a decommissioned server or an unregistered SPN, the target name is unclaimed. Any attacker with `WriteSPN` (`Validated write to service principal name` or write access to `servicePrincipalName`) on any computer or service account—a common low-privilege permission—can register that orphaned SPN on an account they control (**ghost SPN-jacking**). If the attacker also compromises the delegating account, they can obtain service tickets impersonating any user (including administrators) to that claimed service. Severity is **Medium**; constrained delegation to privileged services is audited by `MP.ANSSI.008` and `MP.ANSSI.010`.

#### Remediation

1. Remove obsolete or unused SPN entries from `msDS-AllowedToDelegateTo` on the delegating account, or re-register the SPN on the legitimate service account.
2. Add privileged administrator accounts that must never be delegated to the **Protected Users** security group.

#### Scope and notes

- **Alias resolution via `sPNMappings`:** Queries `msDS-AllowedToDelegateTo` on all enabled and disabled users and computers in the domain, plus `sPNMappings` on `CN=Directory Service` (never a fixed list). A target is considered held if an account holds the exact SPN or—for service classes listed in `sPNMappings`—its `HOST/` alias with the exact same port, instance name, and trailing dot (or absence thereof).
- **Single-domain and DNS-suffix boundaries:** Unclaimed SPNs are reported as findings only when the scanned domain is the sole domain in the forest (from Configuration `crossRef` objects) and the target host is a single-label name or within the domain's DNS suffix. Targets in multi-domain forests, external DNS namespaces, or IP addresses (unless held verbatim) are marked **not assessed** rather than failing, because the pack does not query the Global Catalog or other forests.
- **Ambiguous formats:** Targets missing a service class (`/host`), or matching an account only by differing port, instance name, or trailing dot, are marked **not assessed** (up to 10 listed). Skips if no findings exist and any target is unassessed, a row lacks targets, or `sPNMappings` cannot be read.
- **Visibility and scope limits:** Uses read-only LDAP queries as the scanning identity (named in the result) per [Methodology](../METHODOLOGY.md); in List Object mode (or unknown `dSHeuristics`), unclaimed names are reported as candidates and the check skips. Outside List Object mode, a held SPN on an account the scanning identity cannot read looks unclaimed and fails the check. Does not audit cross-forest delegation, resource-based constrained delegation (`msDS-AllowedToActOnBehalfOfOtherIdentity`), `WriteSPN` ACLs, or whether the delegating account is privileged.
- **Lab note:** A default Windows Server 2022 or 2025 domain has no constrained delegation and passes (inferred, not yet confirmed in a lab).

#### References

- [Elad Shamir: SPN-jacking, an edge case in WriteSPN abuse](https://eladshamir.com/2022/02/10/SPN-jacking.html)
- [Microsoft Learn: Service principal names](https://learn.microsoft.com/windows/win32/ad/service-principal-names)
- [Microsoft Learn: SPN-Mappings attribute](https://learn.microsoft.com/windows/win32/adschema/a-spnmappings)
- [Microsoft Learn: Service-Principal-Name attribute](https://learn.microsoft.com/windows/win32/adschema/a-serviceprincipalname)

<!--- Results --->

%TestResult%
