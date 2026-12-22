This test checks that the domain root object's DACL does not grant read, list, or extended rights to `Anonymous Logon` (`S-1-5-7`).

#### Why this matters

This check is not part of the ANSSI checklist, but complements `MP.ANSSI.039` (`Pre-Windows 2000 Compatible Access`). Broad `Anonymous Logon` grants on the domain object can allow unauthenticated enumeration of users, groups, and password policies—over SAMR or when domain controllers accept anonymous LDAP—enabling attackers to build targeted password-spraying lists without triggering lockouts. Narrower `Anonymous Logon` grants expose only the permitted attributes or subtrees.

#### Remediation

1. Identify any legacy system relying on unauthenticated directory access and provision a dedicated service account for it.
2. Open **Active Directory Users and Computers** (with **View > Advanced Features** enabled), open **Properties > Security > Advanced** on the domain root, and remove **Allow** entries for `ANONYMOUS LOGON`. Keep any **Deny** entries, as they may block access inherited from `Pre-Windows 2000 Compatible Access` (`MP.ANSSI.039`).
3. Avoid running `dsacls "<domain>" /R "NT AUTHORITY\ANONYMOUS LOGON"` unless you have verified there are no **Deny** entries for `ANONYMOUS LOGON`, because `/R` removes both Allow and Deny ACEs.
4. If the result reports that the domain object has no DACL, restore default domain permissions from a clean baseline or backup and run `MP.ANSSI.027`.

#### Scope and notes

- **Severity:** **High**, matching `MP.ANSSI.039`.
- **Evaluation details:** Fails if an ACE grants `Anonymous Logon` (`S-1-5-7`) Read Property (`0x10`, all properties, a property set, or a single attribute), List Contents (`0x4`), List Object (`0x80`), Extended Right (`0x100`, such as SAMR domain enumeration), or Generic Read/Full Control on the domain object or descendant objects. Also fails if the domain object has no DACL (unrestricted access). `ReadPermissions` alone is not flagged, and earlier `Deny` ACEs of matching scope/attribute are subtracted (a property-set Deny is not subtracted from a single-attribute Allow). Confirmed in a lab on Windows Server 2016 that a new domain has no `Anonymous Logon` ACEs and passes. When failing, the result notes whether anonymous LDAP is enabled (`dSHeuristics` 7th character, checked by `MP.ANSSI.016`).
- **Not checked:** DC Group Policy/registry restrictions on anonymous connections, `Anonymous Logon` ACEs on specific sub-OUs or other partitions, `Pre-Windows 2000 Compatible Access` membership (`MP.ANSSI.039` / `MP.ANSSI.056`), and write permissions (`MP.ANSSI.027`).
- **Skipped conditions:** Skips if the domain object or its security descriptor is not returned, or if the LDAP search fails.
- **LDAP queries & credentials:** Uses the pack's read-only LDAP fallback as the current process identity; see [Methodology](../METHODOLOGY.md#read-only-ldap-fallback).

#### References

- [SensePost: Guest vs Null session on Windows](https://sensepost.com/blog/2024/guest-vs-null-session-on-windows/)
- [Microsoft: Requirements for network management functions on domain controllers](https://learn.microsoft.com/windows/win32/netmgmt/requirements-for-network-management-functions-on-active-directory-domain-controllers)
- [Microsoft: Anonymous LDAP operations are disabled on domain controllers](https://learn.microsoft.com/troubleshoot/windows-server/active-directory/anonymous-ldap-operations-active-directory-disabled)
- [Microsoft: MS-ADTS, Authorization](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/4e11a7e6-e18c-46e4-a781-3ca2b4de6f30)

<!--- Results --->

%TestResult%
