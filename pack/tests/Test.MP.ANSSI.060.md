Audits enabled server computer accounts (excluding domain controllers and cluster accounts) to ensure their `pwdLastSet` is within the last `45` days.

#### Why this matters

Domain-joined servers automatically rotate their computer account password every 30 days by default. A password older than 45 days (15 days past the default rotation interval) indicates a stalled Netlogon rotation, prolonged disconnection, or potential tampering, leaving stale machine credentials in place.

#### Remediation

1. On the server, verify the registry values under `HKLM\System\CurrentControlSet\Services\Netlogon\Parameters` (and confirm no GPO overrides them):
   - `DisablePasswordChange` is `0` or does not exist.
   - `MaximumPasswordAge` is `30`.
2. Confirm the `NETLOGON` service is running (`sc.exe query netlogon`).
3. Verify machine-to-AD password synchronization with `nltest /SC_VERIFY:<DomainName>` (where `<DomainName>` is the domain NetBIOS name); both checks should return `0 0x0 NERR_Success`.

#### Scope and notes

- **Server classification and exclusions:** Treats enabled computers whose `operatingSystem` contains `Server` as servers; excludes domain controllers (`MP.ANSSI.019`) and cluster accounts with `MSClusterVirtualServer/` SPNs (`MP.ANSSI.047`).
- **Overlap:** Servers whose password is older than `90` days also fail `MP.ANSSI.046` at higher severity; servers that are offline or no longer authenticating are reported separately by `MP.ANSSI.059`.
- **Computers without `operatingSystem`:** Computers missing `operatingSystem` (excluding gMSAs, and excluding standalone and delegated MSAs that the pack's LDAP query can see—kept if that query fails; see `MP.ANSSI.048` for accounts the search may miss) that are not known disabled, DCs, or cluster accounts and have `pwdLastSet` more than `45` days old or never set are listed in a separate unshortened table (capped at `10,000` rows with a count note) for manual review without failing the check—unless no DC shows `operatingSystem` either, in which case the check skips.
- **Fail-closed behavior:** Skips if `Computers` or `DomainControllers` fail to load, or if no enabled server is found. If `Configuration` is missing, List Object mode is active, or any server has unreadable `userAccountControl`, the check skips when no stale servers are found; confirmed stale servers still fail and note the gap (listing up to 10 unassessed names).
- **Shared collection mechanics:** Uses List Object mode checks as described in [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Servers with passwords unchanged for more than 45 days](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_password_change_server_no_change_45)
- [Microsoft Learn: Domain member — Maximum machine account password age](https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/domain-member-maximum-machine-account-password-age)

<!--- Results --->

%TestResult%
