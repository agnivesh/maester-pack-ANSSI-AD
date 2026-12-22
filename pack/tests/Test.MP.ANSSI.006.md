This test checks that writable and read-only domain controller (RODC) computer accounts have consistent `userAccountControl` flags and Configuration partition entries.

#### Why this matters

Domain controllers are defined by specific `userAccountControl` flags on their computer objects alongside matching `server` and NTDS Settings (`nTDSDSA` or `nTDSDSARO`) objects in the Configuration partition. Inconsistent attributes can result from misconfiguration or third-party software (such as Riverbed), or indicate an attacker attempting to spoof or alter a domain controller's identity and replication state.

#### Remediation

Investigate each reported account and restore the expected configuration:

- **Writable DCs:** Ensure `userAccountControl` includes `SERVER_TRUST_ACCOUNT` (`0x2000`) and `TRUSTED_FOR_DELEGATION` (`0x80000`), and that a `server` object in the Configuration partition references the computer DN via `serverReference` with a child `nTDSDSA` object.
- **RODCs:** Ensure `userAccountControl` includes `PARTIAL_SECRETS_ACCOUNT` (`0x04000000`), `TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION` (`0x01000000`), and `WORKSTATION_TRUST_ACCOUNT` (`0x1000`), and that no writable `nTDSDSA` (non-`nTDSDSARO`) entry points to it.

#### Scope and notes

- **Severity:** Critical (ANSSI level 1).
- **DC detection:** Identifies DCs by `userAccountControl` (`PARTIAL_SECRETS_ACCOUNT` or `SERVER_TRUST_ACCOUNT`), Configuration partition NTDS Settings references, or primary group ID (`521` or `516`). When signs conflict, `Writable` vs `ReadOnly` is decided in strict precedence order: `userAccountControl` first (`PARTIAL_SECRETS_ACCOUNT` wins if both flags are set), then the NTDS Settings entry (`nTDSDSARO` vs `nTDSDSA`), and finally the primary group (`521` vs `516`, the weakest sign because an administrator can change it). Typical `userAccountControl` values are `532480` (`0x82000`) for writable DCs and `83890176` (`0x5001000`) for RODCs; other bits may differ without failing.
- **Entra Kerberos exclusion:** If an RODC-like candidate without a server/site entry exists alongside at least one non-candidate DC (such as a writable DC or a promoted RODC with an NTDS Settings entry), the pack queries `CN=900274c4-b7d2-43c8-90ee-00a9f650e335,CN=AzureAD,CN=System` and excludes it only when its SID matches (naming it in the result). If every detected controller is a candidate (for example, an Entra candidate alongside a staged RODC), the SCP is not queried and all candidates remain in scope even if a SID would match. If the LDAP lookup or SID read fails, it remains in scope with a note; if no matching SCP is found, it remains in scope without a separate note.
- **Not checked:** Whether an RODC has an NTDS Settings entry (staged RODCs lack one until promoted), `msDS-Behavior-Version`, and DCs in other domains. If `msDS-isRODC` is unreadable on an entry, it is treated as writable (causing an RODC to fail rather than pass).
- **Skip / not-pass conditions:** Skips if computers or DC entries fail to load or are empty, if no DC computer account is found, or if accounts with unreadable `userAccountControl` (`0`) exist when no other issue is found (fails with their count if another issue exists). Does not pass when List Object mode is enabled (`dSHeuristics` 3rd char = `1`) or Maester did not return the Configuration partition; an absent `dSHeuristics` value (the default) can still pass with a note (see [Methodology](../METHODOLOGY.md)). Result rows are prefixed with the domain from the object's DN.

#### References

- [ANSSI Active Directory checkpoints: Domain controllers in an inconsistent state](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_dc_inconsistent_uac)
- [Microsoft Learn: Use the UserAccountControl flags to manipulate user account properties](https://learn.microsoft.com/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)
- [Microsoft Learn: NTDS-DSA-RO class](https://learn.microsoft.com/windows/win32/adschema/c-ntdsdsaro)
- [Microsoft Learn: Install a read-only domain controller, staging an RODC account](https://learn.microsoft.com/windows-server/identity/ad-ds/deploy/rodc/install-a-windows-server-2012-active-directory-read-only-domain-controller--rodc---level-200-)

<!--- Results --->

%TestResult%
