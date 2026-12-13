This test checks that the domain preparation of the domain is not at revision 15.

Before a domain gets its first domain controller of a new Windows Server version, `adprep /domainprep` updates its permissions and records how far it got in the `revision` attribute of `CN=ActiveDirectoryUpdate,CN=DomainUpdates,CN=System`. The preparation shipped with Windows Server 2016 sets revision 15. ANSSI says this revision sets overly permissive entries for the Key Admins (RID 526) and Enterprise Key Admins (RID 527) groups, a control path to a full takeover of the domain. Microsoft documents that revision 16, delivered with Windows Server version 1709 and later, removes the Full Control entry of Enterprise Key Admins and grants it full control of the `msDS-KeyCredentialLink` attribute only.

#### Remediation action

ANSSI recommends a domain preparation of at least revision 16. Run the preparation again from a Windows Server installation medium of version 1709 or later (Windows Server 2019, for example): `adprep /forestprep`, then `adprep /domainprep`. This only updates the directory; ANSSI notes that it does not require upgrading the domain controllers or raising the functional levels. Afterwards, check that the revision reads 16 or higher.

#### How the test works

Maester does not collect this object, so the pack reads it itself with one read-only LDAP search:
`CN=ActiveDirectoryUpdate,CN=DomainUpdates,CN=System` of the domain naming context, attribute
`revision`. The test fails when the revision is 15 and passes for any other revision: higher
revisions carry the correction, and lower ones come from older Windows Server versions, before the
Key Admins groups existed.

The search uses the same domain controller and the same TLS mode as Maester's connection, and binds
with no credential, as the identity that runs Maester. The result names that identity. When Maester
was given a credential, the pack cannot use it: it reads as the identity that runs Maester, whose
read access can differ, and the result says so.

The test follows ANSSI, which judges the revision alone. It does not read the permissions of the
domain root, so a domain at revision 15 whose excess entries were removed by hand still fails, and it
does not check the domains of the rest of the forest.

The test does not pass on data it could not read: it is skipped and gives the reason when the
search fails, the object is not found, or its `revision` is missing or not a number.

#### Related links

- [ANSSI Active Directory checkpoints: Bad Active Directory versions](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_adupdate_bad)
- [Microsoft: Domain-wide schema updates](https://learn.microsoft.com/windows-server/identity/ad-ds/deploy/domain-wide-updates)
- [Microsoft: adprep](https://learn.microsoft.com/windows-server/administration/windows-commands/adprep)

<!--- Results --->

%TestResult%
