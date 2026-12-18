This test checks that the default security descriptors of the classes User, Group, Computer and Group-Policy-Container in the schema are the ones that Microsoft documents.

Each class of the schema has a `defaultSecurityDescriptor`: the permissions that a new object of the class gets when its creator gives none. Whoever can change it (ANSSI-AD-028 judges who can) changes the permissions of every object that is created afterwards, for example the users or the group policy objects, without touching an existing object. ANSSI asks to restore the default descriptor of a freshly installed Active Directory.

ANSSI lists this as a warning (point d'attention, grade 1), not as a vulnerability. The test has the Maester severity Medium.

#### Severity levels

| Condition | ANSSI level | Maester severity |
| --- | --- | --- |
| The default security descriptor of one of the four classes differs from the documented one | 1 (warning) | Medium |

#### Remediation action

Restore the documented value of each class listed in the result: remove the added entries and put back the missing ones, with ADSI Edit or `ldp.exe`, connected to the domain controller that holds the schema FSMO role. Then check who can change the class (ANSSI-AD-028). Existing objects keep their permissions: only objects created afterwards get the restored value.

#### How the test works

Maester does not collect the schema, so the pack reads it itself with read-only LDAP searches under the schema partition: the `objectVersion` of the schema head, then the `defaultSecurityDescriptor` of the four classes, found by `lDAPDisplayName` (a filter on the class would miss an object that hides it).

The documented defaults come from Microsoft's schema reference, one page per class (User, Group, Computer, Group-Policy-Container). The pages give them for Windows 2000 Server, Windows Server 2003 and 2003 R2, and Windows Server 2008, 2008 R2 and 2012, and for no later release. The test maps the schema version to the release (13 Windows 2000, 30 and 31 Windows Server 2003 and 2003 R2, 44 and 47 Windows Server 2008 and 2008 R2, 56 Windows Server 2012) and takes the documented value for it.

**The test is skipped for every other schema version**, among them 69 (Windows Server 2012 R2), 87 (2016), 88 (2019 and 2022) and 91 (2025). Microsoft documents no default for these versions, and the published schema update files do not allow one to be derived (they leave out changes that the 2003 pages show). The result says which version it found. So on a domain with Windows Server 2022 or 2025 domain controllers the test is skipped until the defaults of that schema are confirmed on a freshly installed forest in a lab. It is not yet confirmed whether a default Windows Server 2022 or 2025 forest still holds the documented 2012 values.

The comparison is made on parsed entries, not on strings. Each entry (type, flags, rights, object type, inherited object type and trustee) is read; the order of the entries and of the rights, the case, and an alias against the SID it stands for (BA and S-1-5-32-544) do not matter. The protection flag of the DACL counts: the default of Group-Policy-Container is protected. The owner, the group and the SACL are left out. The result lists, for each class that differs, the entries that were added and those that are missing, as written.

The searches use the same domain controller and the same TLS mode as Maester's connection, and bind with no credential, as the identity that runs Maester. The result names that identity. When Maester was given a credential, the pack cannot use it: it reads as the identity that runs Maester, whose read access can differ, and the result says so.

The test does not pass on data it could not read. It is skipped, with the reason, when the connection details or the RootDSE are missing, a search fails, the schema version is missing or not a number, or there is no documented default for it. A class that was not returned, has no value, or has a value that cannot be read as SDDL is not assessed and counted in the result: when another class differs the test fails and gives the count, and otherwise it is skipped.

#### Related links

- [ANSSI Active Directory checkpoints: Default security descriptor modified (schema)](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#warning_schema_default_sd)
- [Microsoft: User class](https://learn.microsoft.com/windows/win32/adschema/c-user)
- [Microsoft: Group class](https://learn.microsoft.com/windows/win32/adschema/c-group)
- [Microsoft: Computer class](https://learn.microsoft.com/windows/win32/adschema/c-computer)
- [Microsoft: Group-Policy-Container class](https://learn.microsoft.com/windows/win32/adschema/c-grouppolicycontainer)
- [Microsoft: Find the current Active Directory schema version](https://learn.microsoft.com/windows-server/identity/ad-ds/deploy/find-active-directory-schema)

<!--- Results --->

%TestResult%
