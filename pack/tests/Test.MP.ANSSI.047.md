Audits enabled Windows failover cluster computer accounts (Cluster Name Objects and Virtual Computer Objects) to ensure their `pwdLastSet` is within the last `3` years.

#### Why this matters

Failover clusters rely on computer accounts for the cluster name (CNO) and clustered services or applications (VCOs). Leaving these accounts with unchanged passwords for years gives an attacker who obtains a stale secret—from an old database copy or former administrator—an extended window to impersonate cluster identities.

#### Remediation

Rotate cluster computer account passwords at least every 3 years:

- Grant cluster administrators **Reset password** permission on the cluster name account in Active Directory Users and Computers in advance.
- If the AD password desynchronizes from the cluster software, take the **Cluster Name** resource offline in **Failover Cluster Manager** and select **More Actions > Repair Active Directory Object** (or run `Repair-ClusterNameAccount`).

#### Scope and notes

- **Cluster identification:** Identifies enabled cluster accounts by a service principal name starting with `MSClusterVirtualServer/` (whole-day age calculation), ignoring disabled accounts. Microsoft documents these as computer accounts without formally documenting this SPN convention, so verify that expected cluster accounts are included or excluded as intended.
- **Overlap:** Cluster nodes themselves are ordinary servers audited by `MP.ANSSI.060`, `MP.ANSSI.046`, and `MP.ANSSI.059`, which exclude cluster accounts.
- **Fail-closed behavior:** Skips if computer accounts fail to load, if no enabled cluster account is found, or if any cluster account has unreadable `userAccountControl` (unless another cluster account fails).
- **Shared collection mechanics:** Uses List Object mode checks as described in [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Windows server cluster accounts with passwords unchanged for more than 3 years](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_password_change_cluster_no_change_3years)
- [Microsoft Learn: Failover cluster accounts overview — Planning ahead for password resets](https://learn.microsoft.com/windows-server/failover-clustering/failover-cluster-accounts-overview#planning-ahead-for-password-resets-and-other-account-maintenance)
- [Microsoft Learn: Troubleshoot password issues with the cluster name account](https://learn.microsoft.com/troubleshoot/windows-server/high-availability/troubleshoot-issues-accounts-used-failover-clusters#troubleshoot-password-issues-with-the-cluster-name-account)
- [Microsoft Learn: Repair-ClusterNameAccount](https://learn.microsoft.com/powershell/module/failoverclusters/repair-clusternameaccount)

<!--- Results --->

%TestResult%
