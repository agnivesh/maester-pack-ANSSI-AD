This test checks that the built-in domain administrator account has not logged on in the last 30 days.

The built-in administrator (relative identifier 500) is exempt from some security policies, so that it can serve as a last resort to repair a misconfigured domain. It is a "break glass" account and must never be used day to day. ANSSI lists this point as a warning (grade 1), not as a vulnerability.

#### Remediation action

Use named administrator accounts for daily work and keep the built-in administrator for emergencies. Give it a long random password and keep that password in a safe that the right people can open if the domain is lost.

When the date is recent although nobody used the account, a Kerberos service ticket issued through S4U2self for it may have updated the attribute. Find the application that asked for that ticket, for example by following the procedure in the Microsoft article linked below.

#### How the test works

The test finds the account by its SID, the SID of the domain followed by 500, and not by its name, which can be changed. It reads the `lastLogonTimestamp` attribute as Maester collects it, and fails when that date is less than 30 days old, or lies in the future. It reports the account whether it is enabled or not.

The attribute has two limits, which come from Active Directory and which the test cannot remove:

- It is replicated with a delay of up to 14 days (by default, the `ms-DS-Logon-Time-Sync-Interval` of the domain, minus a random part), so a logon in the last two weeks may not show yet. A result that passes does not prove that the account was not used in that time.
- A Kerberos service ticket issued for the account through S4U2self updates it too, so a recent date is not always a logon by a person.

An account with no `lastLogonTimestamp` passes when at least one other user shows the attribute, because that proves the attribute can be read: the account never logged on, or its logon is not replicated yet. When no user shows it, the test is skipped, since an attribute that is not set cannot be told from one that was not read.

The test is skipped when the domain or the users were not returned, when the SID of the domain is not known, or when no account with relative identifier 500 is among the users. Only the domain that was collected is checked: run the pack against each domain.

A default Windows Server 2022 or 2025 domain: the built-in administrator is used to build the domain, so **the test fails during the first 30 days**. It passes later if the account is no longer used. A test lab where people sign in with this account always fails. This is inferred and not yet confirmed in a lab.

#### Related links

- [ANSSI Active Directory checkpoints: Built-in domain administrator account used less than 30 days ago](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#warning_rid500)
- [Microsoft: How lastLogonTimestamp is updated with Kerberos S4U2self](https://techcommunity.microsoft.com/t5/core-infrastructure-and-security/how-lastlogontimestamp-is-updated-with-kerberos-s4u2self/ba-p/257135)
- [Microsoft: Last-Logon-Timestamp attribute](https://learn.microsoft.com/windows/win32/adschema/a-lastlogontimestamp)
- [Microsoft: ms-DS-Logon-Time-Sync-Interval attribute](https://learn.microsoft.com/windows/win32/adschema/a-msds-logontimesyncinterval)

<!--- Results --->

%TestResult%
