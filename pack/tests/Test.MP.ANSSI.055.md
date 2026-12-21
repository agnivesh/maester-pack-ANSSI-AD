This test checks that the password of every inter-domain trust account (`$`) has been rotated within the last year.

#### Why this matters

An inter-domain trust account holds the shared secret used to authenticate across a trust relationship. Between Microsoft domains this secret rotates automatically; a password older than one year indicates either an orphaned account from a deleted trust or a broken renewal process on an active trust, leaving an unmonitored or static secret that an attacker could use to forge inter-domain Kerberos tickets.

#### Remediation

For each trust account listed in the results:

- **Deleted trust:** If the trust relationship no longer exists, delete the orphaned trust account manually.
- **Active trust:** Investigate why automatic trust password rotation is failing (for example, connectivity or replication issues between domain controllers) and restore automatic renewal.

#### Scope and notes

- **Evaluated accounts:** Evaluates user objects with `INTERDOMAIN_TRUST_ACCOUNT` (`0x800`) set in `userAccountControl` (including disabled accounts) and reports those whose `pwdLastSet` is older than one year or never set. Results list never-set passwords first, then oldest first.
- **Fail-closed behavior:** Skips if user accounts cannot be read or return an empty list (every domain has user accounts), or if `userAccountControl` is missing on an account (unless another stale trust account is found). See [Methodology](../METHODOLOGY.md) for List Object mode behavior.

#### References

- [ANSSI Active Directory checkpoints: Trust account passwords unchanged for more than a year](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_trusts_accounts)

<!--- Results --->

%TestResult%