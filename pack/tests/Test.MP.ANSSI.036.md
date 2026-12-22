This test checks that no outbound or bidirectional forest trust has SID history enabled (`TREAT_AS_EXTERNAL`), ensuring default forest trust SID filtering remains intact.

#### Why this matters

By default, forest trusts enforce strict SID filtering across forest boundaries. Relaxing this filtering with `TREAT_AS_EXTERNAL` allows the trusted forest to supply SIDs via SID History, enabling an attacker who compromises the trusted forest to spoof local accounts with RIDs >= 1000—or even built-in privileged accounts (RID < 1000, such as Domain Admins and Enterprise Admins) if `PIM_TRUST` is also enabled.

#### Remediation

Verify whether an ongoing migration still requires SID history across the trust. Otherwise, restore default forest trust filtering:

```cmd
netdom trust <forest> /domain:<other trusted forest> /EnableSIDHistory:no
```

#### Scope and notes

- **Evaluated trusts:** Reports outbound or bidirectional (`trustDirection` `2` or `3`) forest trusts (`FOREST_TRANSITIVE`, `0x8`) with `TREAT_AS_EXTERNAL` (`0x40`) set in `trustAttributes`.
- **Sibling flags & checks:** `PIM_TRUST` (`0x400`) is not reported alone because it only relaxes SID filtering when combined with `TREAT_AS_EXTERNAL` (already reported). Inbound-only trusts are excluded; external non-forest trusts are evaluated by `MP.ANSSI.035`.
- **Forest-root scope:** Forest trusts are stored only in the forest root domain; this test skips on child domains (naming the forest root domain to audit) or when domain/forest names are missing.
- **Fail-closed behavior:** Passes in the forest root when no outbound or bidirectional forest trust with `TREAT_AS_EXTERNAL` is found (including when no trusts or only other trust types exist), unless List Object mode is on or `Configuration` was not returned (in which case the check skips). Skips if trusts cannot be read or lack `trustDirection` or `trustAttributes` (unless another trust fails). See [Methodology](../METHODOLOGY.md) for List Object mode behavior.

#### References

- [ANSSI Active Directory checkpoints: Outbound forest trust relationships with sID History enabled](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_trusts_forest_sidhistory)
- [Microsoft Learn: netdom trust](https://learn.microsoft.com/windows-server/administration/windows-commands/netdom-trust)
- [Microsoft Learn: MS-ADTS trustAttributes](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/e9a2d23c-c31e-4a6f-88a0-6646fdb51a3c)

<!--- Results --->

%TestResult%