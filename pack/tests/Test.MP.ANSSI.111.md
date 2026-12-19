This test checks that the permissions of the domain do not let anonymous users read it.

This check is not part of the ANSSI checklist. ANSSI reports the same access when it is given through the Pre-Windows 2000 Compatible Access group (ANSSI-AD-039). It can also be given directly: an entry for Anonymous Logon (S-1-5-7) in the permissions of the domain object. Nobody sees it in the members of the group then.

With such an entry, somebody without an account who reaches a domain controller can list the users, the groups and the password policy of the domain. That is what an attacker needs to guess passwords without locking accounts. Domain controllers answer these questions over the Security Account Manager protocol (SAMR), and decide by the permissions of the directory.

The severity is High, as for ANSSI-AD-039.

#### Remediation action

1. Find out which old system or application needs the access, and give it an account.
2. Open Active Directory Users and Computers with Advanced Features, then Properties of the domain, Security, Advanced.
3. Remove the **Allow** entries of ANONYMOUS LOGON. Leave its **Deny** entries: they can hold back access that comes from elsewhere, such as the Pre-Windows 2000 Compatible Access group (ANSSI-AD-039).

The objects below lose what they inherit from the removed entries. `dsacls "<domain>" /R "NT AUTHORITY\ANONYMOUS LOGON"` is quicker, but removes the Deny entries too. Use it only when there are none.

When the result says that the object has no access list, there is no entry to remove. Restore the default permissions of the domain object: compare with another domain, or use a backup, then run ANSSI-AD-027 as well.

#### How the test works

Maester does not collect security descriptors, so the pack reads that of the domain object itself, with one read-only LDAP search, on the domain controller and with the TLS mode of Maester's connection, as the identity that runs Maester. The result names that identity.

The test fails when an entry allows Anonymous Logon one of these rights, on the domain object or on the objects below it:

- read attributes (0x10), all of them, a property set or a single one;
- list contents (0x4) or list object (0x80);
- an extended right (0x100), such as enumerating the entire domain over SAMR;
- a generic right that holds one of them, or full control.

The right to read only the permissions is no finding. What an earlier deny entry for Anonymous Logon takes away is left out, when the entry is for everything or for the same attribute or right, and reaches the same objects. A deny of a property set is not applied to one attribute of the set. A right limited to one attribute, property set or extended right shows its GUID in the result. An entry that depends on a condition is reported, since the condition is not evaluated.

When the test fails, the result also says whether the forest allows anonymous LDAP searches (seventh character of `dSHeuristics`, judged by ANSSI-AD-016). They are blocked by default, which does not block SAMR.

A new domain has no entry for Anonymous Logon on the domain object, so the test passes. This was confirmed in a lab on a domain created with Windows Server 2016. The entries for Everyone are no finding: the token of an anonymous user does not hold Everyone, unless a setting of the controllers says so.

A domain object without any access list lets everybody do everything, so the test fails for it.

The test is skipped when the domain object or its permissions were not returned, or when the search fails. The reason is given.

Some things are not checked:

- whether the domain controllers refuse anonymous connections (Group Policy and registry settings);
- entries for Anonymous Logon on single objects or organizational units below the domain, and on the other partitions;
- the members of the Pre-Windows 2000 Compatible Access group (ANSSI-AD-039 and ANSSI-AD-056);
- rights to write: ANSSI-AD-027 reports those of Anonymous Logon with the others.

#### Related links

- [SensePost: Guest vs Null session on Windows](https://sensepost.com/blog/2024/guest-vs-null-session-on-windows/)
- [Microsoft: Requirements for network management functions on domain controllers](https://learn.microsoft.com/windows/win32/netmgmt/requirements-for-network-management-functions-on-active-directory-domain-controllers)
- [Microsoft: Anonymous LDAP operations are disabled on domain controllers](https://learn.microsoft.com/troubleshoot/windows-server/active-directory/anonymous-ldap-operations-active-directory-disabled)
- [Microsoft: MS-ADTS, Authorization](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/4e11a7e6-e18c-46e4-a781-3ca2b4de6f30)

<!--- Results --->

%TestResult%
