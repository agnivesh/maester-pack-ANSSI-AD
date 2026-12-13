This test checks that the objects every analysis of who controls the domain depends on can be found and their permissions read.

ANSSI's analysis needs AdminSDHolder, the built-in Administrator (RID 500) and krbtgt (RID 502) accounts, Domain Admins (RID 512), and Schema Admins (RID 518) and Enterprise Admins (RID 519). When the identity running the scan cannot see one of them, or cannot read its permissions, checks of privileged access are blind for it. ANSSI notes that this does not indicate a vulnerability by itself: it means that permissions of these objects were changed, which may be a deliberate attempt to hide them, or that the scan ran with too few rights.

#### Remediation action

Look at the permissions of the objects listed in the result, and of the containers above them, for deny entries or removed read rights, and restore the defaults. If the scan ran on a domain controller, ANSSI suggests an elevated session so that User Account Control does not filter the groups of the account.

#### How the test works

Maester does not read security descriptors, so the pack reads them itself with read-only LDAP
searches that send the LDAP SD flags control set to owner, group and DACL (never the SACL, which
needs a privilege an ordinary account lacks):

- `CN=System` of the domain, one level, filter `(&(objectClass=container)(cn=AdminSDHolder))`;
- the domain naming context, filter `(objectSid=<SID>)`, for the domain SID that Maester collected
  followed by 500, 502 and 512, and by 518 and 519 when the scanned domain is the forest root
  domain (the RootDSE names the same root and default naming contexts). The groups are found by
  SID, since their names are translated in localized installations.

The test fails for each object the search does not return, or whose search answers noSuchObject
(the object or the container searched is missing, or hidden from the identity that read) and for each object whose security descriptor is not returned or does not parse cleanly
(an offset or a size outside the bytes, no DACL, an entry that cannot be read). The descriptor is
read byte by byte, which works on every platform.

The searches use the same domain controller and the same TLS mode as Maester's connection, and bind
with no credential, as the identity that runs Maester. The result names that identity: the verdict
is about what that identity can read. When Maester was given a credential, the pack cannot use it:
it reads as the identity that runs Maester, whose read access can differ, and the result says so.

Some things are not checked:

- Schema Admins and Enterprise Admins from a child domain: they are objects of the forest root
  domain, and a domain controller of another domain does not return them or their permissions to
  these searches. The result says so. **Run the pack against the forest root domain too**;
- other attributes of these objects, such as group members;
- the audit part of the descriptors (SACL).

If the domain, its SID or the RootDSE was not read, or a search fails for another reason than
noSuchObject (a connection or bind failure, for example), the test is skipped and gives the error:
such a failure does not tell whether the objects are readable.

Each row of the result table starts with the domain that holds the object, read from its distinguished name.

#### Related links

- [ANSSI Active Directory checkpoints: Critical objects unavailable](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_critical_objects)
- [Microsoft: MS-ADTS, LDAP_SERVER_SD_FLAGS_OID](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/3888c2b7-35b9-45b7-afeb-b772aa932dd0)
- [Microsoft Learn: Appendix C, Protected accounts and groups in Active Directory](https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)

<!--- Results --->

%TestResult%
