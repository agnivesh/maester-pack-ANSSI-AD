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
whose owner is not one of the four expected ones. An object without a creation date is judged.

It also leaves out the Exchange health mailboxes, as ANSSI has done since 31 May 2021. Exchange
creates these accounts itself, below `CN=Monitoring Mailboxes,CN=Microsoft Exchange System Objects`
of the domain, and creates them again when they are deleted. The test leaves out an object only when
its name is `HealthMailbox` followed by 32 hexadecimal digits and it is directly in that container.
A name alone is no proof: whoever may create a user may give it that name, so such an object
anywhere else is judged. The result says how many were left out.

The results group the objects by owner, the owners with the most objects first, with up to 3
example objects each. An owner is named when it is one of the objects read.

The search uses the same domain controller and the same TLS mode as Maester's connection, and binds
with no credential, as the identity that runs Maester. The result names that identity. When Maester
was given a credential, the pack cannot use it: it reads as the identity that runs Maester, whose
read access can differ, and the result says so.

Some things are not checked:

- other kinds of objects, such as containers, contacts or DNS records;
- the permissions the owners have been given on top of ownership;
- objects of other domains of the forest.

Enterprise Admins is a group of the forest root domain. In that domain its SID is known. In another
domain, the SID of the root comes from the trust with the root that Maester collected, or, when
there is none, as in a domain deeper in the forest, from the `nCName` of the cross-reference of the
root in the configuration partition, which the pack reads with the LDAP control for extended names
(1.2.840.113556.1.4.529). An
owner with RID 519 of any other domain, such as Enterprise Admins of another forest, is reported.

The test does not pass on data it could not read:

- If the domain or its SID was not read, the search fails, or no object is found whose class can
  be read (every domain holds users and groups, so an empty answer points to missing read
  access), the test is skipped and gives the reason.
- An object older than 7 days whose owner was not returned, or whose descriptor does not parse, is
  not assessed. When the test finds no other problem but such objects exist, it is skipped and gives
  their number. When it finds a problem anyway, it fails and gives their number in the result.
- When neither the trusts nor the cross-reference give the SID of the forest root domain, an object
  older than 7 days whose owner has RID 519 is not assessed either; the other owners are judged.
- An object older than 7 days that hides its class from the reader, with an owner that is not
  one of the four, is not assessed either: it may be one of the objects ANSSI judges.
- A search finds every object of a container on which the identity has the List Contents right. In
  List Object mode (third character of `dSHeuristics` is 1, which is not the default), whoever
  controls an object can hide it from an identity without that right, and nothing shows that it is
  missing. When the mode is on, or Maester did not return the configuration that holds it, the test
  does not pass. When `dSHeuristics` returns no value, as
  by default, the result says so: an attribute that is not readable looks the same.

Windows itself hides the class of some objects from ordinary accounts. Counting them as not assessed
would skip the test for every such account, so they are left out, and each result gives their
number:

- the objects below `CN=System`, except `CN=Policies`, which holds the GPOs. The schema allows users
  and groups there, but creating one takes a right on `CN=System` that only administrators have by
  default;
- the `CN=NTDS Quotas`, `CN=TPM Devices` and `CN=Infrastructure` objects and what is below them,
  where the default schema does not allow the classes ANSSI judges;
- the container `CN=Keys` of the domain, which Windows Server 2016 and later create for key
  credentials. By default only administrators and key administrators can read it. An object below it
  that hides its class is not left out;
- the BitLocker recovery information of a computer, when its owner was not read either. It is told
  by its place, directly below a computer, and by its name: the date, time and time zone of its
  creation, then a GUID in braces, such as
  `2005-09-30T17:08:23-08:00{063EA4E1-220C-4293-BA01-4754620A96E7}`. By default only Domain Admins
  and SYSTEM can read such an object, so one whose owner could be read is judged like any other
  object that hides its class.

An object with a SID is never left out. The place or the name is no proof: an administrator can
create a user below `CN=System`, and whoever controls a group managed service account stored below
a computer can give it such a name and hide its class, its SID and its owner. Run the test as an
administrator to read the classes.

Objects in a container whose contents the identity may not list go unnoticed: whoever owns an
organizational unit can deny that right on it, also outside List Object mode. The result states this.

#### Related links

- [ANSSI Active Directory checkpoints: Incorrect object owners](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#vuln_owner)
- [Microsoft: MS-ADTS, LDAP_SERVER_SD_FLAGS_OID](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/3888c2b7-35b9-45b7-afeb-b772aa932dd0)
- [Microsoft: Checking Object Visibility (MS-ADTS 5.1.3.3.6)](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/4a7705f7-c61e-4020-86a7-41a44fb233e5)
- [Microsoft: Domain-wide updates, operations 82 and 83 (the Keys container)](https://learn.microsoft.com/windows-server/identity/ad-ds/deploy/domain-wide-updates)
- [Microsoft: Active Directory security groups](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-groups)

<!--- Results --->

%TestResult%
