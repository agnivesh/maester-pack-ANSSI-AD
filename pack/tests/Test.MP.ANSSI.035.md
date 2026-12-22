This test checks that every outbound or bidirectional external trust to a domain outside the forest has SID filtering (quarantine) enabled.

#### Why this matters

An outbound trust allows accounts from the trusted domain to access resources in the local domain. Without SID filtering (`QUARANTINED_DOMAIN`), an attacker who compromises the trusted domain can forge SIDs (such as SID History) to spoof any account in the local domain with a RID >= 1000 and, if any dangerous control path is exposed to such accounts, escalate privileges to Domain Admins.

#### Remediation

Enable quarantine on each listed trust relationship (first confirm no active migration depends on SID history across the trust, as SID filtering strips non-native SIDs):

```cmd
netdom trust <local domain> /domain:<external trusted domain> /Quarantine:yes
```

Remove any external trusts that are no longer needed, and avoid establishing outbound trusts to lower-trust domains.

#### Scope and notes

- **Evaluated trusts:** Reports outbound or bidirectional (`trustDirection` `2` or `3`) Windows domain trusts (`trustType` `1` or `2`) where `trustAttributes` lacks `QUARANTINED_DOMAIN` (`0x4`), `WITHIN_FOREST` (`0x20`), and `FOREST_TRANSITIVE` (`0x8`).
- **Exclusions & edge cases:** Outbound or bidirectional forest trusts with `TREAT_AS_EXTERNAL` (SID history enabled) are evaluated by `MP.ANSSI.036`; MIT and DCE realm trusts carry no SIDs. Legacy intra-forest trusts missing `WITHIN_FOREST` are reported so their flags can be corrected.
- **Fail-closed behavior:** Passes when no unfiltered outbound or bidirectional external trust is reported (including when no trusts exist), unless List Object mode is on or `Configuration` was not returned (in which case the check skips). Skips if trust objects cannot be read or lack `trustDirection`, `trustType`, or `trustAttributes` (unless another trust fails). See [Methodology](../METHODOLOGY.md) for List Object mode behavior.

#### References

- [ANSSI Active Directory checkpoints: Unfiltered outbound domain trust relationship](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_trusts_domain_notfiltered)
- [Microsoft Learn: netdom trust](https://learn.microsoft.com/windows-server/administration/windows-commands/netdom-trust)
- [Microsoft Learn: MS-ADTS trustAttributes](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/e9a2d23c-c31e-4a6f-88a0-6646fdb51a3c)

<!--- Results --->

%TestResult%