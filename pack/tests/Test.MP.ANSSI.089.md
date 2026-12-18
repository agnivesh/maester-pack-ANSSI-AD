This test checks that no class of the Active Directory schema lets user, computer or group policy objects be created below a computer object.

Computer objects can create child objects by default. If a schema class can be created below a computer object, and that class in turn can hold users, computers or group policy containers, an attacker who controls a computer account can create such objects. ANSSI gives CVE-2021-34470 as an example: the class `ms-Exch-Storage-Group` of Exchange, derived from `container`, lists `computer` as a possible superior.

ANSSI lists this as a warning (point d'attention, grade 2), not as a vulnerability. The test has the Maester severity Medium.

#### Severity levels

| Condition | ANSSI level | Maester severity |
| --- | --- | --- |
| A class can be created below a computer object and can hold user, computer or group policy objects | 2 (warning) | Medium |

#### Remediation action

- `ms-Exch-Storage-Group`: apply the Exchange cumulative update that removes `computer` from its `possSuperiors`: Exchange Server 2016 CU21 or Exchange Server 2019 CU10 or later, as ANSSI says (CVE-2021-34470).
- `ms-Exch-Protocol-Cfg-Shared-Server`: ANSSI says that the server is probably an Exchange installed with a version before 2010. When it is up to date, the value `computer` can be removed from `possSuperiors` of this class, for example with ADSI Edit or `ldp.exe`, connected to the domain controller that holds the schema FSMO role.
- Another class: ask whoever created it to remove the dangerous values.

#### How the test works

Maester does not collect the schema, so the pack reads the `classSchema` objects itself with one read-only LDAP search under the schema partition, with the filter `(objectClass=*)` so that an object that hides its class is still returned. It keeps the objects of the class `classSchema` and reads `lDAPDisplayName`, `subClassOf`, `possSuperiors`, `systemPossSuperiors`, `objectClassCategory` and `isDefunct`.

The rule follows Microsoft's description of the schema:

- The possible superiors of a class are the values of `possSuperiors` and `systemPossSuperiors` of the class and of its superclasses, up to `top`. Auxiliary classes give no possible superior.
- An object of a class can be created below a parent when the class of the parent, or one of its superclasses, is a possible superior of the class. For a computer object, the parent classes are `computer`, `user`, `organizationalPerson`, `person` and `top`.
- Defunct classes and abstract or auxiliary classes (`objectClassCategory` 2 and 3) cannot have an object and are left out. When a defunct class and a class in use have the same name, the class in use counts. Two classes in use with one name cannot be told apart: that name and the classes derived from it are counted as not assessed.
- The test starts at `computer`, and at each class derived from it (`msDS-ManagedServiceAccount`, for example), whose objects are computer objects too. It follows the classes that can be created below them, then those below those. It reports every class that can be created directly below such a parent and from which an object of `user`, `groupPolicyContainer` or one of their subclasses (`computer` and `inetOrgPerson` among them) can be reached. The result gives the class, the target classes and the shortest path.

The pack calculates this itself. The constructed attribute `possibleInferiors` is not used: it describes what an object of a class can hold, and the classSchema object is not a computer.

The search uses the same domain controller and the same TLS mode as Maester's connection, and binds with no credential, as the identity that runs Maester. The result names that identity. When Maester was given a credential, the pack cannot use it: it reads as the identity that runs Maester, whose read access can differ, and the result says so.

A domain controller leaves out an attribute that the identity may not read, without saying so. A class whose `possSuperiors` or `systemPossSuperiors` is hidden then looks like a class without them, and the test cannot tell the difference, because many classes have none. Authenticated users can read the schema by default. A passing result repeats this limit.

The test judges the definitions, not the objects that exist. It does not look at who can create objects below which computer.

A default Windows Server 2022 or 2025 schema, without Exchange, should pass: the classes that Microsoft lists with `computer` as possible superior (such as `serviceConnectionPoint`, `printQueue` and `msDFSR-LocalSettings`) are not containers that can hold users. This is inferred from Microsoft's schema reference, which documents classes up to Windows Server 2012, and is not yet confirmed in a lab.

The test does not pass on data it could not read. It is skipped, with the reason, when the connection details or the RootDSE are missing, the search fails, no class is returned, or the class `computer` or its superclasses were not returned. It also does not pass, and is skipped when it finds nothing else, when:

- a class has a name or superclasses that were not returned (the number is given): its possible superiors may be incomplete;
- an object of the schema partition hides its class: it may be a class, so it is counted as not assessed;
- List Object mode is on (third character of `dSHeuristics` is 1), or Maester did not return the configuration, so the mode is unknown.

When the test finds a class anyway, it fails and gives these counts in the result.

#### Related links

- [ANSSI Active Directory checkpoints: Schema class allowing dangerous object creation](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#warning_schema_posssuperiors)
- [Microsoft: CVE-2021-34470, Microsoft Exchange Server elevation of privilege](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-34470)
- [Microsoft: Characteristics of object classes](https://learn.microsoft.com/windows/win32/ad/characteristics-of-object-classes)
- [Microsoft: Containers and leaves](https://learn.microsoft.com/windows/win32/ad/containers-and-leaves)
- [Microsoft: Active Directory schema changes in Exchange Server 2019](https://learn.microsoft.com/exchange/plan-and-deploy/active-directory/ad-schema-changes-2019)

<!--- Results --->

%TestResult%
