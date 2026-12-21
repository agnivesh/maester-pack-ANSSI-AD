This test checks that the forest-wide `dSHeuristics` attribute on the Directory Service object does not enable dangerous or unhardened settings.

#### Why this matters

`dSHeuristics` controls global Active Directory behaviors by character position. Misconfigured positions can allow unauthenticated LDAP or NSPI operations (`fLDAPBlockAnonOps`, `fAllowAnonNSPI`), exclude privileged groups from SDProp protection (`dwAdminSDExMask`), disable UPN/SPN uniqueness checks (`DoNotVerifyUPNAndOrSPNUniqueness`), disable CVE-2021-42291 permission hardening (`AttributeAuthorizationOnLDAPAdd`, `BlockOwnerImplicitRights`), or relax encryption requirements for confidential attributes (`DisableConfidentialAttributeEncryptionRequirements`).

#### Remediation

Reset any dangerous `dSHeuristics` characters and enable the CVE-2021-42291 hardening flags on `CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,<forest root DN>` using `adsiedit.msc` or PowerShell, **preserving all other character positions**:

- Position 7 (`fLDAPBlockAnonOps`): `0` (or any value other than `2`).
- Position 8 (`fAllowAnonNSPI`): `0`.
- Position 16 (`dwAdminSDExMask`): `0`.
- Position 21 (`DoNotVerifyUPNAndOrSPNUniqueness`): `0`.
- Positions 28 & 29 (`AttributeAuthorizationOnLDAPAdd`, `BlockOwnerImplicitRights`): `1`.
- Position 31 (`DisableConfidentialAttributeEncryptionRequirements`): `0`.

Example hardened value preserving standard defaults with positions 28 and 29 set to `1`: `0000000001000000000200000001130`.

#### Scope and notes

- **Severity mapping:** The test reports overall severity **Critical** in Maester, with per-finding severities in the results table:
  - **Critical (ANSSI 1):** `fAllowAnonNSPI` != `0` or `dwAdminSDExMask` != `0`.
  - **High (ANSSI 2):** `fLDAPBlockAnonOps` = `2`, `DoNotVerifyUPNAndOrSPNUniqueness` != `0`, `DisableConfidentialAttributeEncryptionRequirements` != `0`, or `AttributeAuthorizationOnLDAPAdd` / `BlockOwnerImplicitRights` = `2`.
  - **Low (ANSSI 4):** `AttributeAuthorizationOnLDAPAdd` or `BlockOwnerImplicitRights` != `1` (effective value: characters outside `0`–`3` count as `1`).
- **Missing/unreadable values:** Missing characters default to `0`. An unset `dSHeuristics` attribute cannot be distinguished from an unreadable one and never passes because positions 28 and 29 are not explicitly `1`. Skips if the Configuration partition is not returned.
- **Forest scope:** `dSHeuristics` is forest-wide; the `Domain` column displays the forest root domain (or the scanned domain if forest data is unavailable).

#### References

- [ANSSI Active Directory checkpoints: Dangerous dsHeuristics settings](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_dsheuristics_bad)
- [Microsoft Learn: MS-ADTS dSHeuristics](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/e5899be4-862e-496f-9a38-33950617d2c5)
- [Microsoft Support: KB5008383 Active Directory permissions updates (CVE-2021-42291)](https://support.microsoft.com/topic/kb5008383-active-directory-permissions-updates-cve-2021-42291-536d5555-ffba-4248-a60e-d6cbc849cde1)

<!--- Results --->

%TestResult%