This test checks that no inbound or bidirectional external or forest trust explicitly enables Kerberos TGT delegation (`CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION`).

#### Why this matters

An inbound trust allows local accounts to authenticate to resources in a partner domain or forest. When unconstrained TGT delegation is enabled across that trust, a compromised server configured for unconstrained delegation in the partner domain can capture forwarded TGTs from authenticating local users and impersonate them back into the local domain.

#### Remediation

Since the July 2019 Windows updates, TGT delegation across incoming trusts is denied by default unless explicitly enabled. On Windows Server 2012 and later, disable it from the local (trusted) domain for each listed partner trust:

```cmd
netdom trust <local domain> /domain:<trusting partner domain> /EnableTGTDelegation:No
```

#### Scope and notes

- **Evaluated trusts:** Evaluates trusts where `trustDirection` has the inbound bit (`0x1`) set (normally `1` Inbound or `3` Bidirectional; any unexpected direction values are reported in hex) outside the forest (`WITHIN_FOREST`, `0x20`, not set) and reports those with `CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION` (`0x800`) set in `trustAttributes`.
- **Exclusions:** Intra-forest trusts (`WITHIN_FOREST`), outbound-only trusts, and trusts without `0x800` are not reported.
- **Fail-closed behavior:** Passes when no in-scope inbound or bidirectional trust outside the forest has `CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION` (`0x800`) set (including when no trusts or only outbound or intra-forest trusts exist), unless List Object mode is on or `Configuration` was not returned (in which case the check skips). A pass does not by itself prove TGT delegation is denied—operators should also verify the July 2019 Windows updates are installed, because this check does not inspect patch level. Skips if trusts cannot be read or lack `trustDirection` or `trustAttributes` (unless another trust fails). See [Methodology](../METHODOLOGY.md) for List Object mode behavior.

#### References

- [ANSSI Active Directory checkpoints: Inbound trust relationships with delegation](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_trusts_tgt_deleg)
- [Microsoft Learn: netdom trust](https://learn.microsoft.com/windows-server/administration/windows-commands/netdom-trust)
- [Microsoft Learn: MS-ADTS trustAttributes](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/e9a2d23c-c31e-4a6f-88a0-6646fdb51a3c)
- [Microsoft Support: KB4490425 TGT delegation across incoming trusts](https://support.microsoft.com/help/4490425)

<!--- Results --->

%TestResult%