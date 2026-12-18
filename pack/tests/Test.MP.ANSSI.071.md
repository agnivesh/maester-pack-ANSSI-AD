This test checks that no inbound trust relationship explicitly allows Kerberos delegation.

An inbound trust relationship means another domain or forest trusts the local domain, so accounts of the local domain can use resources of that third-party domain. By design, such a trust can allow delegating Kerberos tickets: a resource of the third-party domain then authenticates as the account that authenticated to it.

If delegation is allowed, a compromised resource of the third-party domain can impersonate the accounts that use it. This may lead to a privilege escalation from the third-party domain to the local domain.

#### Remediation action

Any inbound trust must deny Kerberos delegation to the trusting resource. On Windows Server 2012 and
later, TGT delegation can be disabled for each trust relationship listed in the results. Run the
following command in the local domain, which is the trusted side of an inbound trust, and name the
trusting partner domain with `/domain:`:

```
netdom trust <local domain> /domain:<trusting partner domain> /EnableTGTDelegation:No
```

Since the updates of July 2019, TGT delegation across a trust is denied unless
`CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION` is set on it, so the command clears a flag that was set
explicitly.

#### How the test works

The test reads the trust objects of the domain and reports a trust relationship when all of the following apply:

- The trust is inbound or bidirectional (`trustDirection` is 1 or 3): another domain or forest trusts the local domain.
- The trust is not within the forest (`WITHIN_FOREST`, `0x20`, is not set in `trustAttributes`).
- Delegation is explicitly allowed: `CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION` (`0x800`) is set in `trustAttributes`.

Intra-forest trust relationships (`WITHIN_FOREST`), trust relationships without this flag, and outbound-only trust relationships are not reported.

The results list the trusts in the order of their partner names. A direction value other than 1 or 3
is shown in hexadecimal.

Each row of the result table starts with the domain that holds the object, read from its distinguished name. A row without one shows the domain that was scanned.

The test passes when the domain has no trust relationship. If the read of the trusts fails, the
domain controller returns nothing for them and the test is skipped.

A trust relationship whose `trustDirection` or `trustAttributes` was not returned cannot be
assessed, and is never counted as compliant. When another trust is reported, the test fails and
gives the number of trusts it could not assess; otherwise it is skipped.

In List Object mode (third character of `dSHeuristics` is 1, which is not the default), a trust can be hidden from the search without a trace. When the mode is on, or Maester did not return the configuration, so that the mode is unknown, the test does not pass: it is skipped with that reason when it finds nothing wrong. When it finds something, it fails and says so in the result. When `dSHeuristics` returned no value, as by default, the test can still pass, and the result says that the mode could be on.

#### Related links

- [ANSSI Active Directory checkpoints: Inbound trust relationships with delegation](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_trusts_tgt_deleg)
- [MS-ADTS: trustAttributes](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/e9a2d23c-c31e-4a6f-88a0-6646fdb51a3c)
- [KB4490425: TGT delegation across incoming trusts](https://support.microsoft.com/help/4490425)

<!--- Results --->

%TestResult%
