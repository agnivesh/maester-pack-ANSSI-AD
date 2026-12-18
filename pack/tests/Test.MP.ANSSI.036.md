This test checks that no outbound forest trust relationship has SID history enabled, that is that forest trusts keep their default filtering.

An outbound forest trust means the local forest trusts the other forest. This extends the security boundary of the local forest to include the trusted forest. By default, forest trusts are filtered more strictly than external trusts. This filtering can be relaxed so that the forest trust is treated like an external trust and the SID history mechanism is enabled, for example during a migration.

When the filtering is relaxed, the trusting forest is endangered by the trusted forest. An attacker
having compromised the trusted forest can spoof any user or computer of the local forest, except
accounts with a RID lower than 1000 (built-in accounts and groups), and even those when the trust is
also a Privileged Identity Management trust (see below). This attacker can therefore access every
resource of the local forest. If a dangerous control path is exposed to any "spoofable" account
(virtually any account other than the built-in ones), the attacker could also escalate privileges up
to "Domain Admins" and compromise the entire forest.

#### Remediation action

First clarify the rationale behind the current configuration. SID history may have been enabled on purpose for an ongoing migration that requires it.

Otherwise, restore the default filtering of each forest trust listed in the results:

```
netdom trust <forest> /domain:<other trusted forest> /EnableSIDHistory:no
```

#### How the test works

The test reads the trust objects of the domain and reports a trust relationship when all of the following apply:

- The trust is outbound or bidirectional (`trustDirection` is 2 or 3): the local forest trusts the other forest.
- The trust is a forest trust: `FOREST_TRANSITIVE` (`0x8`) is set in `trustAttributes`.
- The filtering is relaxed: `TREAT_AS_EXTERNAL` (`0x40`) is set in `trustAttributes`.

The test does not read `PIM_TRUST` (`0x400`) on its own. On a forest trust, that flag only has an
effect together with `TREAT_AS_EXTERNAL`: the trust then becomes a Privileged Identity Management
trust for SID filtering, which is more permissive than `TREAT_AS_EXTERNAL` alone. It also lets
through the SIDs with a RID lower than 1000, so even Domain Admins and Enterprise Admins of the
local forest can be spoofed. Such a trust has `TREAT_AS_EXTERNAL` and is reported. A forest trust
with `PIM_TRUST` but without `TREAT_AS_EXTERNAL` keeps the default filtering and is not reported.

Inbound-only trusts are not reported: with an inbound trust, the other forest is the one that trusts the local forest. Trusts to domains outside of the forest that are not forest trusts are evaluated by ANSSI-AD-035.

Each row of the result table starts with the domain that holds the object, read from its distinguished name. A row without one shows the domain that was scanned.

The trusts with other forests are stored only in the forest root domain, so the test assesses
that domain alone. On any other domain of the forest it is skipped and names the forest root
domain to run the pack against; it is also skipped when the domain controller did not return the
name of the domain or of the forest. In the forest root domain, the test passes when the domain
has no trust relationship. If the read of the trusts fails, the domain controller returns nothing
for them and the test is skipped.

A trust relationship whose `trustDirection` or `trustAttributes` was not returned cannot be
assessed, and is never counted as compliant. When another trust is reported, the test fails and
gives the number of trusts it could not assess; otherwise it is skipped.

In List Object mode (third character of `dSHeuristics` is 1, which is not the default), a trust can be hidden from the search without a trace. When the mode is on, or Maester did not return the configuration, so that the mode is unknown, the test does not pass: it is skipped with that reason when it finds nothing wrong. When it finds something, it fails and says so in the result. When `dSHeuristics` returned no value, as by default, the test can still pass, and the result says that the mode could be on.

#### Related links

- [ANSSI Active Directory checkpoints: Outbound forest trust relationships with sID History enabled](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_trusts_forest_sidhistory)
- [MS-ADTS: trustAttributes](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/e9a2d23c-c31e-4a6f-88a0-6646fdb51a3c)

<!--- Results --->

%TestResult%
