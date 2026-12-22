This test checks that only privileged principals own or hold dangerous permissions on the domain's DPAPI backup key (`BCKUPKEY*`) objects under `CN=System`.

#### Why this matters

Windows uses the Data Protection API (DPAPI) to protect user secrets such as saved credentials, browser data, and certificate private keys. A domain-wide DPAPI backup key stored in Active Directory can decrypt any domain user's DPAPI-protected data offline, and Microsoft provides no supported way to rotate it.

#### Remediation

1. Open **ADSI Edit** or use `dsacls` to inspect the `CN=BCKUPKEY*,CN=System,<domain>` objects listed in the results and restore their default permissions (`SYSTEM` only on `secret` class objects, plus inherited domain-root admin rights).
2. ANSSI does not recommend any custom ACL changes on DPAPI backup key objects.
3. If an unauthorized principal may have accessed the backup key, changing permissions alone is insufficient—plan to rotate all secrets protected by DPAPI across the domain.

#### Scope and notes

- **Severity levels:** **Critical** (ANSSI level 1) if a non-privileged principal owns the object or holds Full Control, WriteDACL, WriteOwner, WriteProperty (all), or all extended rights; **High** (ANSSI level 2) for secondary dangerous rights such as creating child objects.
- **Evaluation details:** Searches one level under `CN=System` for `BCKUPKEY*` without filtering by `objectClass=secret` (because Windows hides the class from standard accounts). Inherited rights targeting user/group attributes have no effect on `secret` objects and are ignored.
- **Not checked:** Direct read access to the secret value (`currentValue` is never returned over LDAP per MS-ADTS 3.1.1.4.4) and domain replication rights such as DCSync (`MP.ANSSI.027`).
- **Skipped / not-pass conditions:** Standard domain accounts can see `BCKUPKEY*` names but cannot read their DACLs, causing this check to skip—run as **Domain Admins** or **Administrators**. When no confirmed dangerous right is found, also skips if no `BCKUPKEY*` objects are found, if List Object mode (`dSHeuristics` 3rd character = `1`) is enabled or the Configuration partition was not returned (a domain with no `dSHeuristics` value—the default—is not skipped and only adds a note), or if required objects/ACLs cannot be parsed; if a confirmed dangerous right is found on any readable key, the check **fails** and reports the gap. Unconditionally skips if required domain context or the LDAP search itself fails.
- **Shared mechanics:** Privileged principal resolution, List Object mode, read-only LDAP fallback, and Exchange group notes are documented in [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Dangerous ACLs expose DPAPI key objects](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_permissions_dpapi)
- [Microsoft: MS-ADTS, Checking Object Visibility](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/4a7705f7-c61e-4020-86a7-41a44fb233e5)
- [Microsoft: Secret class, default security descriptor](https://learn.microsoft.com/windows/win32/adschema/c-secret)
- [Microsoft: MS-ADTS, Extended Access Checks](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/e6685d31-5d87-42d0-8a5f-e55d337f47cd)
- [Microsoft: Split permissions in Exchange Server](https://learn.microsoft.com/exchange/permissions/split-permissions/split-permissions)

<!--- Results --->

%TestResult%
