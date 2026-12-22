Audits Active Directory groups in the domain for circular nesting loops, including groups that are members of themselves.

#### Why this matters

Although circular group nesting does not grant extra permissions in Active Directory, it can cause group-expansion scripts, access-review tools, and identity-governance workflows to fail or return incomplete results.

#### Remediation

For each reported loop, determine which nesting relationship is intended and remove the redundant group membership(s) so that nesting flows in one direction only.

#### Scope and notes

- **Domain-local graph:** Builds the nesting graph from both `member` (with range retrieval) and `memberOf` backlinks across groups in the collected domain (case-insensitive DN comparison), reporting each strongly connected component once with its groups and size (a self-nested group is a loop of `1`). Cross-domain/cross-forest loops and `primaryGroupID` memberships are not included.
- **Fail-closed and visibility limits:** Skips if the domain or groups cannot be read or return empty, or if any object with `member` hides its `objectClass` or a `memberOf`-referenced DN in the domain was not returned (unless a loop is already found). Because `member` and `memberOf` share the `Membership` property set, denying read access to that set makes groups appear empty and can hide a loop; a loop of groups hiding both `objectClass` and `Membership` is also missed.
- **Shared collection mechanics:** Uses read-only LDAP fallback (without `Connect-Maester` credentials) and List Object mode checks as described in [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Loops in group memberships](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_group_loop)
- [Microsoft Learn: Member attribute](https://learn.microsoft.com/windows/win32/adschema/a-member)
- [Microsoft Learn: Membership property set](https://learn.microsoft.com/windows/win32/adschema/r-membership)
- [Microsoft Learn: Searching using range retrieval](https://learn.microsoft.com/windows/win32/adsi/attribute-range-retrieval)
- [Microsoft Learn: Access checks on search (MS-ADTS 3.1.1.4.3)](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/8271b44d-a755-4872-a762-1ac57152099d)

<!--- Results --->

%TestResult%
