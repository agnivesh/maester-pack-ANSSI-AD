This test checks that the users, computers, managed service accounts, groups, organizational units and GPOs of the domain are owned by the domain's administrators.

Every object in Active Directory has an owner, and the owner can always change the object's permissions, whatever they currently say. By default the owner is the account that created the object (or Domain Admins when an administrator created it), so a helpdesk account that created users, or a service account that joined computers to the domain, keeps that power over them for good. An attacker who takes over such an account can grant itself full control over the objects it owns, quietly and without any group change.

#### Remediation action

ANSSI expects these objects to be owned by Domain Admins (the domain SID followed by 512), Enterprise Admins (the SID of the forest root domain followed by 519), Administrators (S-1-5-32-544) or SYSTEM (S-1-5-18). For each owner listed in the results, check whether that account should really be able to take control of those objects. If not, give the objects back to Domain Admins, for example with Active Directory Users and Computers (Properties, Security, Advanced, Owner).

Then make it a habit: when delegated accounts create objects, reset the owner afterwards, or have the objects created by an administrative process.

#### How the test works

Maester does not collect owners, so the pack reads them itself with one read-only paged LDAP search
under the domain naming context: filter `(objectClass=*)`, attributes `name`, `objectClass`,
`whenCreated`, `objectSid` and `nTSecurityDescriptor`, with the LDAP SD flags control set to the
owner alone, so that an identity without administrative rights can read it. The owner SID is read
from the descriptor bytes, which works on every platform.

The search returns every object of the domain, and the test keeps the users (computers and managed
service accounts included), groups, organizational units and GPOs. A filter on the class would be
faster, but the directory treats a value the reader may not see as if it did not exist: an owner
who denies reading `objectClass` would make the object vanish from the results. On a large domain
the search therefore also reads the other objects, such as containers, contacts and DNS records.

The test ignores objects created in the last 7 days, as ANSSI does, and fails for each older object
whose owner is not one of the four expected ones. An object without a creation date is judged. The
results group the objects by owner, the owners with the most objects first, with up to 3 example
objects each. An owner is named when it is one of the objects read.

The search uses the same domain controller and the same TLS mode as Maester's connection, and binds
with no credential, as the identity that runs Maester. The result names that identity. When Maester
was given a credential, the pack cannot use it: it reads as the identity that runs Maester, whose
read access can differ, and the result says so.

Some things are not checked:

- other kinds of objects, such as containers, contacts or DNS records;
- the permissions the owners have been given on top of ownership;
- objects of other domains of the forest.

Enterprise Admins is a group of the forest root domain. In that domain its SID is known; in a child
domain right below the root, it is read from the trust with the root that Maester collected. An
owner with RID 519 of any other domain, such as Enterprise Admins of another forest, is reported.

The test does not pass on data it could not read:

- If the domain or its SID was not read, the search fails, or no object is found whose class can
  be read (every domain holds users and groups, so an empty answer points to missing read
  access), the test is skipped and gives the reason.
- An object older than 7 days whose owner was not returned, or whose descriptor does not parse, is
  not assessed. When the test finds no other problem but such objects exist, it is skipped and gives
  their number. When it finds a problem anyway, it fails and gives their number in the result.
- In a domain deeper in the forest, no trust gives the SID of the forest root domain. An object
  older than 7 days whose owner has RID 519 is then not assessed either; the other owners are
  judged.
- An object older than 7 days that hides its class from the reader, with an owner that is not
  one of the four, is not assessed either: it may be one of the objects ANSSI judges. Objects
  whose class Windows hides by default are left out, because they cannot be: those below
  `CN=System` (except `CN=Policies`), `CN=NTDS Quotas`, `CN=TPM Devices` and
  `CN=Infrastructure`, and the BitLocker recovery information below a computer. An object with a
  SID is never left out.

BitLocker recovery information is told by its place, directly below a computer, and by its name:
the date, time and time zone of its creation, then a GUID in braces, such as
`2005-09-30T17:08:23-08:00{063EA4E1-220C-4293-BA01-4754620A96E7}`. The name is no proof: whoever
controls a group managed service account stored below a computer can give it such a name and hide
its class and its SID. Every result therefore gives the number of objects left out for this reason.
It does not change the verdict, since every domain that stores BitLocker keys has such objects. Run
the test as an administrator to read their class.

An object in a container whose contents the reader may not list is missed without a count: no search
returns it.

#### Related links

- [ANSSI Active Directory checkpoints: Incorrect object owners](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_owner)
- [Microsoft: MS-ADTS, LDAP_SERVER_SD_FLAGS_OID](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/3888c2b7-35b9-45b7-afeb-b772aa932dd0)
- [Microsoft: Active Directory security groups](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-groups)

<!--- Results --->

%TestResult%
