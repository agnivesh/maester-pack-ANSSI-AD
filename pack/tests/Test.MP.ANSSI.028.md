This test checks that only privileged principals own or hold dangerous permissions on the Active Directory Schema container and its class and attribute definitions.

#### Why this matters

The Active Directory schema defines every object class and attribute across the entire forest, including each class's `defaultSecurityDescriptor`. An attacker who can modify schema objects can alter the default permissions applied to every newly created user, group, or computer—granting themselves persistent backdoor access across all domains in the forest that is difficult to detect and undo.

#### Remediation

1. Restore the default permissions on any flagged schema object using **ADSI Edit** or `dsacls "<DN>" /S /T` (which restores default permissions from the schema).
2. Schema modifications should only occur temporarily during forest functional level upgrades or schema-extending installations (such as Exchange), and any temporary delegations must be reverted immediately afterward.
3. Keep `Schema Admins` empty between planned schema updates.

#### Scope and notes

- **Severity levels:** **Critical** (ANSSI level 1) if a non-privileged principal owns a schema object or holds Full Control, WriteDACL, WriteOwner, WriteProperty (all), all extended rights, or `WriteProperty` on `defaultSecurityDescriptor`; **High** (ANSSI level 2) for secondary rights such as creating child objects in the schema container.
- **Evaluation details:** Evaluates the Schema container (`DMD` class) and all classSchema and attributeSchema objects inside it. Class and attribute definitions have no separate default permissions and inherit from the Schema container.
- **Not checked / child-domain caveat:** Does not evaluate the SDDL strings stored *inside* `defaultSecurityDescriptor` attributes. When run from a child domain, that child domain's `Domain Admins` remain in the expected privileged set and are not flagged.
- **Skipped / not-pass conditions:** Skips unconditionally if required directory data is missing or a search fails. When List Object mode (`dSHeuristics` 3rd character = `1`) is enabled, the Configuration partition is missing, or schema objects/ACLs cannot be parsed, the test does not pass—it skips only when nothing is found, and still **fails** (reporting the unassessed items) if a dangerous right is found.
- **Shared mechanics:** Privileged principal resolution, List Object mode, read-only LDAP fallback, and Exchange group notes are documented in [Methodology](../METHODOLOGY.md).

#### References

- [ANSSI Active Directory checkpoints: Dangerous ACLs expose schema objects](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_permissions_schema)
- [Microsoft: DMD class, default security descriptor](https://learn.microsoft.com/windows/win32/adschema/c-dmd)
- [Microsoft: Default-Security-Descriptor attribute](https://learn.microsoft.com/windows/win32/adschema/a-defaultsecuritydescriptor)
- [Microsoft: Split permissions in Exchange Server](https://learn.microsoft.com/exchange/permissions/split-permissions/split-permissions)

<!--- Results --->

%TestResult%
