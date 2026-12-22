This test checks that no Active Directory schema class allows `user`, `computer`, or `groupPolicyContainer` objects to be created beneath a `computer` object.

#### Why this matters

By default, computer accounts can create child objects beneath themselves. If a schema class lists `computer` (or a superclass of `computer`) in `possSuperiors` or `systemPossSuperiors`, and that class can itself contain users, computers, or Group Policy containers, an attacker who compromises a single computer account can create unauthorized security principals or GPO containers (as in CVE-2021-34470 involving `ms-Exch-Storage-Group`).

#### Remediation

- **`ms-Exch-Storage-Group`:** Apply Exchange Server 2016 CU21, Exchange Server 2019 CU10, or later to remove `computer` from `possSuperiors` (CVE-2021-34470).
- **`ms-Exch-Protocol-Cfg-Shared-Server`:** After confirming legacy Exchange versions (pre-2010) are decommissioned or updated, remove `computer` from `possSuperiors` on the class in the Schema partition using ADSI Edit or `ldp.exe` connected to the Schema Master DC.
- **Other classes:** Work with the application or schema owner to remove `computer` (or its superclasses) from `possSuperiors` or `systemPossSuperiors` (including on any superclass supplying an inherited superior).

#### Scope and notes

- **ANSSI classification:** Warning (grade 2), Maester severity **Medium**.
- **Schema evaluation:** Evaluates non-defunct structural `classSchema` definitions (`objectClassCategory` not `2` or `3`) using `subClassOf`, `possSuperiors`, and `systemPossSuperiors` (auxiliary classes contribute no superiors; `possibleInferiors` is not used). Does not audit existing object instances or ACLs.
- **gMSA & dMSA handling:** Windows Server 2012+ ships `msDS-GroupManagedServiceAccount` (a `computer` subclass) with `computer` as a possible superior; the pack excludes it beneath `computer` subclasses when `computer` is an own or inherited superior, while still evaluating what can be created beneath it. `msDS-DelegatedManagedServiceAccount` (Windows Server 2025) is not confirmed in Microsoft's schema reference and is reported if its schema lists `computer`.
- **Lab baseline & fail-closed behavior:** A default Windows Server 2022 schema without Exchange is expected to pass (inferred from Microsoft's schema reference; not yet confirmed in a lab); Windows Server 2025 is unconfirmed. Skips if the schema or `computer` class cannot be read, or if classes have missing names/superclasses, duplicate in-use names, hidden-class objects, or List Object mode (unless a finding is present). If the scanning identity lacks read access to `possSuperiors` or `systemPossSuperiors`, the directory can silently omit those attributes without error, so a passing result does not prove every superior relationship was visible. See [Methodology](../METHODOLOGY.md) for LDAP fallback, credential caveat, and List Object mode details.

#### References

- [ANSSI Active Directory checkpoints: Schema class allowing dangerous object creation](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#warning_schema_posssuperiors)
- [Microsoft MSRC: CVE-2021-34470](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-34470)
- [Microsoft Learn: Characteristics of object classes](https://learn.microsoft.com/windows/win32/ad/characteristics-of-object-classes)
- [Microsoft Learn: Active Directory schema changes in Exchange Server 2019](https://learn.microsoft.com/exchange/plan-and-deploy/active-directory/ad-schema-changes-2019)

<!--- Results --->

%TestResult%