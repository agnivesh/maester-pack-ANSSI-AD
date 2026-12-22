This test checks that no writable or read-only domain controller runs an operating system past its Microsoft end of extended support.

#### Why this matters

Domain controllers store the credentials and secrets for every account in the domain. Once an operating system reaches end of support, newly discovered vulnerabilities remain unpatched, allowing an attacker who compromises an obsolete domain controller to read or modify the entire directory.

#### Remediation

1. Deploy new domain controllers running a supported Windows Server version (preferably the latest).
2. Transfer any Flexible Single Master Operations (FSMO) roles to the new domain controllers.
3. Demote and decommission the obsolete domain controllers.

Extended Security Updates (ESU) are a temporary, paid stop-gap rather than a supported state; ESU-covered versions are still reported by this test.

#### Scope and notes

- **Evaluated scope:** Evaluates DCs of the collected domain (identified by primary group `516`/`521` or Configuration partition DC entries) by comparing `operatingSystem` against Microsoft Lifecycle extended support end dates (from Windows 2000 `2010-07-13` through Windows Server 2025 `2034-11-14`; Semi-Annual Channel `2022-08-09`; Annual Channel 23H2 `2025-10-24`, detected via `operatingSystemVersion` build `25398`, which is Maester's mapping rather than Microsoft's display string). A version fails the day after its end date.
- **Entra Kerberos exclusion:** Excludes Microsoft Entra Kerberos (`AzureADKerberos`) candidates when their SID matches the documented SCP (`CN=900274c4-b7d2-43c8-90ee-00a9f650e335,CN=AzureAD,CN=System`), as in ANSSI-AD-006—but only when at least one detected controller is not a candidate. If every detected controller is a candidate (such as an Entra candidate and a staged RODC), all are kept without querying the SCP, and a retained candidate with an empty `operatingSystem` is not excluded (causing a skip only when no other obsolete controller is found; otherwise the check fails on confirmed findings).
- **Skip / not-pass conditions:** Never passes if any DC has an empty or unrecognized `operatingSystem` (fails with the unassessed count if another DC is obsolete; skips otherwise). Skips if computers or DC entries are missing or no DC is found. Does not pass when List Object mode is enabled (`dSHeuristics` 3rd char = `1`) or the Configuration partition is not returned (unknown mode); an absent `dSHeuristics` value (the default) can still pass with a note that List Object mode could be on (see [Methodology](../METHODOLOGY.md)). Result rows are prefixed with the domain from the object's DN.

#### References

- [ANSSI Active Directory checkpoints: Domain controllers with an obsolete operating system](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_dc_obsolete)
- [Microsoft Lifecycle: Windows Server](https://learn.microsoft.com/lifecycle/products/)
- [Microsoft Lifecycle: Windows Server 2016](https://learn.microsoft.com/lifecycle/products/windows-server-2016)
- [Microsoft Lifecycle: end of support in 2025, including Annual Channel 23H2](https://learn.microsoft.com/lifecycle/end-of-support/end-of-support-2025)
- [Microsoft Learn: Windows Server servicing channels](https://learn.microsoft.com/windows-server/get-started/servicing-channels-comparison)

<!--- Results --->

%TestResult%
