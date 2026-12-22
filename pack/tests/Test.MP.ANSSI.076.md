Checks that the built-in domain Administrator account (RID 500) has not logged on in the last 30 days. ANSSI lists this checkpoint as a warning (grade 1).

#### Why this matters

The built-in Administrator account (RID 500) is exempt from certain security policies and lockout restrictions so it can serve as a last-resort recovery account. Using it for day-to-day administration increases the risk of credential theft (such as Pass-the-Hash or Kerberos ticket harvesting) on a non-lockable, highest-privilege account and obscures audit accountability.

#### Remediation

1. Use dedicated, named administrator accounts for all daily administrative tasks and reserve the built-in RID 500 account strictly for break-glass domain recovery.
2. Assign the RID 500 account a long, random password and store it in a secure physical or enterprise vault with dual-control access.
3. If `lastLogonTimestamp` is recent despite no human sign-in, investigate whether an application requested a Kerberos service ticket for the account via S4U2self (which updates `lastLogonTimestamp`) using Microsoft's troubleshooting guidance.

#### Scope and notes

- **SID-based lookup and state:** Finds the account by `<domain-SID>-500` (not by name, which can be renamed) and fails if `lastLogonTimestamp` is within the last 30 days or in the future, whether the account is enabled or disabled.
- **Active Directory replication and S4U2self limits:** `lastLogonTimestamp` replicates with a delay of up to 14 days by default (`ms-DS-Logon-Time-Sync-Interval` minus a random percentage), so a passing result does not rule out a logon in the past two weeks; conversely, a Kerberos S4U2self ticket request updates the attribute without an interactive logon.
- **Unset vs. unreadable:** An account with no `lastLogonTimestamp` passes only if at least one other user in the snapshot has `lastLogonTimestamp` populated (proving readability); otherwise the check skips.
- **Skip and domain scope:** Skips if domain or user data is missing, the domain SID is unknown, or no RID 500 user is found. Audits only the collected domain; run the pack against each domain.
- **Lab note:** In a newly built Windows Server 2022 or 2025 domain, the built-in Administrator is used during setup, so this check fails during the first 30 days (inferred, not yet confirmed in a lab).

#### References

- [ANSSI Active Directory checkpoints: Built-in domain administrator account used less than 30 days ago](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#warning_rid500)
- [Microsoft: How lastLogonTimestamp is updated with Kerberos S4U2self](https://techcommunity.microsoft.com/t5/core-infrastructure-and-security/how-lastlogontimestamp-is-updated-with-kerberos-s4u2self/ba-p/257135)
- [Microsoft Learn: Last-Logon-Timestamp attribute](https://learn.microsoft.com/windows/win32/adschema/a-lastlogontimestamp)
- [Microsoft Learn: ms-DS-Logon-Time-Sync-Interval attribute](https://learn.microsoft.com/windows/win32/adschema/a-msds-logontimesyncinterval)

<!--- Results --->

%TestResult%
