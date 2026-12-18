This test checks that only privileged principals can create a delegated managed service account (dMSA), or control one.

This check is not part of the ANSSI checklist. It was added because whoever can create a dMSA in any organizational unit, which a help desk delegation of "create all child objects" allows, can make it the successor of any account and receive the rights and keys of that account. Akamai described this ("BadSuccessor") in May 2025.

A dMSA is an account type of Windows Server 2025 that replaces a service account. Its link `msDS-ManagedAccountPrecededByLink` and its state `msDS-DelegatedMSAState` tell the key distribution center (KDC) which account it succeeds. Whoever creates an object controls it, and a dMSA can be created in any organizational unit, container or domain root where the schema allows it.

Microsoft's update of 12 August 2025 for Windows Server 2025 (CVE-2025-53779) makes the KDC refuse a link that only the dMSA holds: the link must exist on both sides, as in a real migration. A domain controller with the update therefore needs control over the account too. What is left is the use of a dMSA to act with the rights, and obtain the keys, of an account that the attacker already controls, in a way that leaves other traces (Akamai, August 2025). The attribute stays writable. The patch level of a domain controller cannot be read from the directory, so the test judges the rights whatever the update.

The severity depends on the domain controllers, as a dMSA can be used only by a controller with Windows Server 2025. It is High when one runs it, or when the operating system of one was not read or is not a known older version (so a later release cannot lower it), or the controllers were not returned. It is Medium when all were read and none runs it: the right cannot be used yet, but it stays in the directory, and the result says which case it is.

#### Remediation action

Remove the entries listed in the result. For a delegation that lets a team create objects in an organizational unit, replace "create all child objects" by the classes it needs (computer, user or group), for example in the Delegation of Control wizard or with `dsacls`. The result says what to change for each right found. Set the owner of the places and of the dMSAs to Domain Admins. Keep the creation of dMSAs, and the write of their link attributes, to Tier 0 administrators.

#### How the test works

The test reads the schema first. When it has no class `msDS-DelegatedManagedServiceAccount`, which comes with a Windows Server 2025 schema, the test passes and says that it is not applicable. This holds only when the schema was read, and when no object of it hides its class. A schema that has the class but no Windows Server 2025 domain controller is judged like any other: Akamai says that the feature exists once a domain controller has Windows Server 2025, and the entries stay in the directory until that day.

The places are the objects whose class, or one of its superclasses, is a possible superior of the dMSA class in the schema (organizational units, containers and the domain root in Windows Server 2025), found with one search of the domain with a filter on these classes; the accounts are not read. Group policy containers, a subclass of container with one object for each GPO, are left out, so that a domain with thousands of GPOs does not return them all: a right on one is not reported, and the result says so. Then the existing dMSAs, with a search on their class. The searches page by 1,000 objects: a domain with 5,000 organizational units and a few thousand other containers needs about ten requests for the places, one for the dMSAs, one for the objects that hide their class, and a few for the schema. For each, the test reads the owner and the permissions and reports, for principals outside the privileged set:

- on a place: the right to create child objects for all classes (`CreateAnyChild`) or for the dMSA class (`CreateDmsa`), full control, changing the permissions or the owner, and being the owner. An entry to create another class only (such as computer) is not reported, and nor is an entry that a deny entry takes away;
- on a dMSA: full control, writing all attributes, writing `msDS-ManagedAccountPrecededByLink` or `msDS-DelegatedMSAState`, changing the permissions or the owner, and being the owner.

An entry that the objects below inherit is shown once, on the object where it is set, with the number of objects that inherit it ("inherited by N objects below"), not on each of them. An inherited entry whose origin is not among the places read is shown where it was found.

The principals that are expected are those of ANSSI-AD-027: the privileged groups of ANSSI and their members, and the principals to which Windows gives rights by default. The Exchange groups of a default Exchange setup have wide rights on the domain root, which are reported when they match (see the page of ANSSI-AD-049).

The KDS root key, which dMSAs need to have a password, is not a condition: the container that holds it can be read by administrators only, so its absence cannot be proven.

The test does not pass on data it could not read. It is skipped, with the numbers, when:

- the permissions of a place or of a dMSA were not returned or cannot be parsed;
- objects of the domain came back without a class (the search by class cannot see an object that hides it). The test finds them with a second search of the objects that are not users, groups or places, and counts those without a class;
- List Object mode is on (third character of `dSHeuristics` is 1) or Maester did not return the configuration: an organizational unit can then be hidden from the search without a trace;
- the privileged accounts cannot be listed, the schema or a search fails (the result gives the error);
- the class has no `schemaIDGUID`, so that the right to create it cannot be told from another.

A right that is found makes the test fail whatever else was not read, and the result says what was not read. When the schema lacks one of the two attributes, writing it is not judged, and the result says so. The test reads as the identity that runs Maester and names it.

A default Windows Server 2022 domain has no such class and the test passes as not applicable. A default Windows Server 2025 domain has no right outside the privileged set on the domain root, the Managed Service Accounts container or the organizational units; this is inferred from Microsoft's default descriptors and has not yet been confirmed in a lab.

#### Related links

- [Akamai: BadSuccessor, abusing dMSA to escalate privileges in Active Directory](https://www.akamai.com/blog/security-research/abusing-dmsa-for-privilege-escalation-in-active-directory)
- [Akamai: BadSuccessor is dead, long live BadSuccessor(?)](https://www.akamai.com/blog/security-research/badsuccessor-is-dead-analyzing-badsuccessor-patch)
- [Microsoft: CVE-2025-53779, Windows Kerberos elevation of privilege vulnerability](https://msrc.microsoft.com/update-guide/vulnerability/cve-2025-53779)
- [Microsoft: Delegated managed service accounts overview](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/delegated-managed-service-accounts/delegated-managed-service-accounts-overview)
- [Microsoft: ms-DS-Managed-Service-Account class (superclass of the dMSA, possible superiors)](https://learn.microsoft.com/windows/win32/adschema/c-msds-managedserviceaccount)

<!--- Results --->

%TestResult%
