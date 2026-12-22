This test checks that every writable and read-only domain controller has authenticated within the last 45 days.

#### Why this matters

Domain controllers must authenticate and rotate their machine passwords at least every 30 days. A domain controller that has not authenticated for over 45 days is out of sync with the domain, no longer replicates, and may be an abandoned or unpatched server whose secrets and state can no longer be trusted.

#### Remediation

1. Reinstall or decommission any out-of-sync domain controller.
2. When provisioning the computer account for a reinstalled domain controller, use `djoin` to avoid introducing an unintended `OWNER` control path on the computer object.

#### Scope and notes

- **Severity:** Critical (ANSSI level 1).
- **Evaluated scope:** Evaluates DCs of the collected domain (identified by primary group `516`/`521` or Configuration partition DC entries) and fails when `lastLogonTimestamp` is older than 45 whole days (the 45-day threshold absorbs the default 14-day `lastLogonTimestamp` replication delay and 30-day password cycle). Disabled DC accounts are still checked.
- **Entra Kerberos exclusion:** Excludes Microsoft Entra Kerberos (`AzureADKerberos`) candidates when their SID matches the documented SCP (`CN=900274c4-b7d2-43c8-90ee-00a9f650e335,CN=AzureAD,CN=System`), as they never perform interactive/machine logons. Applies only when at least one detected controller is not a candidate (if all detected controllers are candidates, none are excluded); unmatched/unreadable cases follow the same fallback as ANSSI-AD-006.
- **Skip / not-pass conditions:** Never passes if any DC lacks `lastLogonTimestamp` (fails with the unassessed count if another DC is inactive; skips otherwise). Skips if computers or DC entries are missing or no DC is found. When List Object mode is enabled (`dSHeuristics` 3rd char = `1`) or the Configuration partition is not returned, the test skips when no inactive DC is found and fails when one is found; an absent `dSHeuristics` value (the default) can still pass with a note that List Object mode could be on (see [Methodology](../METHODOLOGY.md)). Result rows are prefixed with the domain from the object's DN.

#### References

- [ANSSI Active Directory checkpoints: Inactive domain controllers](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_password_change_inactive_dc)
- [Microsoft Learn: Djoin](https://learn.microsoft.com/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/ff793312(v=ws.11))
- [Microsoft Learn: ms-DS-Logon-Time-Sync-Interval attribute](https://learn.microsoft.com/windows/win32/adschema/a-msds-logontimesyncinterval)

<!--- Results --->

%TestResult%
