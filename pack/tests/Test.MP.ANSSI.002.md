This test checks that only privileged principals can modify Active Directory certificate templates in the forest.

#### Why this matters

A certificate template defines what an enterprise certification authority (CA) issues and to whom. Any non-privileged principal who owns a template or holds write permissions on it can enable enrollee-supplied subject names and authentication EKUs (creating an ESC1/ESC4-style abuse path), then enroll as a domain administrator and authenticate to take over the forest.

#### Remediation

1. Open the Certificate Templates console (`certtmpl.msc`), ADSI Edit (`adsiedit.msc`), or use `dsacls` to inspect the reported templates, starting with those published by a CA.
2. Remove the non-privileged owner or dangerous ACEs listed in the result and restore default permissions for the `PKI-Certificate-Template` class.
3. Ensure only administrators own and can modify certificate templates; grant other accounts only Read and, where required, Enroll or Autoenroll permissions.

#### Scope and notes

- **Severity:** Critical (ANSSI level 1) when a CA publishes the template and a non-privileged principal owns it or holds Full Control, WriteDACL, WriteOwner, or WriteProperty on any attribute; High (ANSSI level 2) when the template is unpublished or the right is only potentially dangerous.
- **Evaluated scope:** Reads all objects under `CN=Public Key Services,CN=Services` in the Configuration partition. On templates, write access to any single attribute counts; default `PKI-Certificate-Template` permissions and standard Enroll/Autoenroll entries are ignored.
- **Sibling boundaries:** Enrollment rights (including all extended rights) are checked by ANSSI-AD-003, not here.
- **Privileged set & Exchange groups:** Uses the [Methodology](../METHODOLOGY.md) default privileged groups (plus Local System, Enterprise Domain Controllers, Principal Self, and forest-root privileged groups). Exchange shared-permissions groups are reported intentionally (see [Methodology](../METHODOLOGY.md), PrivExchange); update Exchange or move to Active Directory split permissions.
- **Child-domain & forest-root limits:** Local Domain Admins of the scanned domain are treated as privileged. In a child domain, accounts privileged only via forest-root groups are recognized via `memberOf` (up to 20 security-group hops) only when a global catalog DC is queried and not through root `Administrators` or nested root groups.
- **Access & evaluation caveats:** Uses the pack's LDAP fallback (ignores `Connect-Maester` credentials; see [Methodology](../METHODOLOGY.md)). Enrollment services without readable `certificateTemplates` cause published templates to be treated as unpublished (High); callback/conditional ACEs are evaluated as if met, and conditional or non-matching-group Deny ACEs are not subtracted.
- **Skip / not-pass conditions:** Does not pass if a CA-published template is missing or hidden, if List Object mode (`dSHeuristics` 3rd char = `1`) is enabled or the Configuration partition is not returned (an unreadable `dSHeuristics` value when Configuration data is present looks absent and only adds a note, so the check can still pass), or if objects hide their class/permissions or cannot be parsed. Skips if `CN=Public Key Services` is missing, required Maester collections or RootDSE partitions are missing, an LDAP search fails, or all findings are ambiguous due to unreadable group memberships (except well-known broad groups such as Everyone, Authenticated Users, Domain Users, and Domain Computers, which always fail). Passes if no templates exist in the forest.

#### References

- [ANSSI Active Directory checkpoints: Dangerous ACLs expose certificate template objects](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_adcs_template_control)
- [Microsoft Learn: PKI-Certificate-Template class, default security descriptor](https://learn.microsoft.com/windows/win32/adschema/c-pkicertificatetemplate)
- [Microsoft Learn: Manage certificate templates](https://learn.microsoft.com/windows-server/identity/ad-cs/manage-certificate-templates)
- [Microsoft Learn: Split permissions in Exchange Server](https://learn.microsoft.com/exchange/permissions/split-permissions/split-permissions)

<!--- Results --->

%TestResult%
