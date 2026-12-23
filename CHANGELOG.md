# Changelog

Changes to the ANSSI Active Directory Maester Pack. Each release has a section named after its
version, which is the `Version` in `pack/maester-pack.json`.

## 0.1.0

Initial release of the ANSSI Active Directory Maester Pack.

105 checks. `MP.ANSSI.001` to `MP.ANSSI.075` map to each numbered checkpoint of the ANSSI and
CERT-FR checklist "Points de contrôle Active Directory" (CERTFR-2020-DUR-001): 61 cover their
checkpoint fully and 14 in part. `MP.ANSSI.076` to `MP.ANSSI.090` cover 14 of the points that
ANSSI lists as warnings (088 is not implemented). `COVERAGE.csv` documents partial-coverage
boundaries. `MP.ANSSI.101` to `MP.ANSSI.116` cover additional AD and ADCS attack paths; the
README explains why each was added.

### Checks

- Privileged accounts and groups: how many there are, the age of their passwords and the policy
  that applies to them, Kerberos preauthentication, service principal names, reversible encryption,
  `adminCount`, Protected Users and authentication policy silos, and who controls them
  (015, 018, 021, 032, 033, 034, 050, 051, 062, 063, 073).
- Permissions and owners: AdminSDHolder, the domain controllers, the DFSR settings of SYSVOL,
  the DPAPI backup keys, the KDS root keys, the partition roots, the schema, the group policies of
  privileged accounts and the right to link them, the owners of objects, and whether the critical
  objects can be read at all (005, 022 to 028, 030, 049, 058).
- Certificates: the certification authority objects, the certificate templates, enrollment in
  the name of somebody else, and weak CA certificates (001 to 004).
- DNS: the DnsAdmins group, the zones that accept nonsecure updates, and the permissions of the
  DNS container (013, 014, 029).
- Domain controllers: consistent attributes, supported operating system, password age, last
  logon, Kerberos encryption types and SYSVOL replication (006, 007, 019, 020, 040, 054).
- Read-only domain controllers: password replication lists and groups, privileged accounts
  already cached, and krbtgt accounts left behind (052, 065 to 069).
- Delegation and Kerberos: unconstrained, constrained and resource-based delegation, accounts
  limited to DES, preauthentication, the age of the krbtgt password, and AES for service accounts
  (008 to 011, 043, 044, 045, 057).
- Trusts: SID filtering, SID history across forest trusts, delegation, and the age of trust
  passwords (035, 036, 055, 071).
- Accounts, computers and groups: dormant accounts, passwords that never expire, Guest, primary
  groups, SID history, the Pre-Windows 2000 Compatible Access group, group loops, and the passwords
  and activity of servers, clusters and managed service accounts
  (031, 037, 039, 041, 042, 046, 047, 048, 053, 056, 059, 060, 061, 070, 072).
- Domain and forest settings: `dSHeuristics`, functional level, domain preparation, display
  specifiers, reversible encryption, smart card password rotation and the right to join computers
  (012, 016, 017, 038, 064, 074, 075).
- Warnings of ANSSI: use of the built-in administrator, members of privileged groups from outside the
  forest or without protection, logon scripts, `adminCount`, old passwords, reversible encryption, dates
  in the future, DNS zones stored twice, replication rights, AdminSDHolder inheritance, schema classes
  below computers, and menu scripts on SYSVOL (076 to 087, 089, 090).
- Beyond the checklist: rights to create or control delegated managed service accounts, constrained
  delegation to a service name that nobody holds, certificate templates that give group rights, any
  purpose, an enrollment agent certificate or a name of choice from a version 1 template, accounts that
  need no password, the account of Entra seamless single sign-on, key credentials, the confidentiality
  of LAPS passwords, rights of anonymous users to read the domain, privileged accounts missing
  `NOT_DELEGATED`, non-DC computers or broad default groups in privileged groups, default domain
  password length and lockout policy thresholds, DCSync principals with service principal names, and
  write permissions on `msDS-KeyCredentialLink` (101 to 116).

### How the checks work

- 19 checks use only the data that Maester's `Get-MtADDomainState` collects. The other 86 also read
  the directory with LDAP searches of the pack: same domain controller and TLS mode as Maester's
  connection, no credential, as the identity that runs Maester. The result names that identity.
- Checks 006, 007, 019, 020, 024, 040 and 054 exclude the Microsoft Entra Kerberos server object
  (`AzureADKerberos`), recognized by its SID from its connection point, when the domain has other
  domain controllers.
- Check 048 reads group, standalone and delegated managed service accounts with LDAP searches of the
  pack, and 046, 059 and 060 exclude standalone managed service accounts from computers that may be
  servers.
- Check 053 compares SID history values against the privileged accounts and groups of the scanned
  domain in addition to well-known SIDs and domain SIDs below RID 1000.
- Check 054 reads the SYSVOL DFSR migration state (`msDFSR-Flags`) and NTFRS member objects so
  unfinished migrations fail.
- A check does not pass when it knows that data it needs was not read. It is skipped and says why,
  or, when it found a problem anyway, fails and gives what it could not assess. Active Directory
  does not always show that something is hidden: the page of each check states these limits.
- Disabled accounts are reported where ANSSI does not exclude them.
- An object can be hidden from a search: its owner can deny others the right to read its class, or the
  forest can be in List Object mode (a `dSHeuristics` setting). The checks that can tell count such
  objects or name the mode, and do not pass.
- Maester reads one domain per run. A check that needs the forest root domain says so in another
  domain of the forest. In a child domain, the checks of privileged accounts recognize the Enterprise
  Admins group of the root by its SID and say that its members were not checked there.
- Read-only domain controllers and their krbtgt accounts come from Maester's data and from the pack's
  own search, and the result names those that only one of the two found.
- Checks 008 and 010 treat the domain controllers of other domains of the forest as privileged
  targets, by host name, from the entries of the configuration partition that Maester returns; the
  result table names their domain. They do not pass when a domain controller entry has no host name,
  or when a target names a controller by a GUID that no controller of the scanned domain holds
  while the forest has controllers of other domains. Their result says that accounts of other
  domains are not read. Check 009 says in its passing result that the domain controllers of other
  domains were not read.

### Pack

- A banner image for the pack index.
- A guide (prerequisites, connection and run steps) and a report menu with views of the results.
- Each test links to its documentation page in this repository.
- All 105 checks pass unit tests on mocked data and have run with 0 errors across all three domains of
  the GOAD lab (Windows Server 2016 and 2019, including a child domain and enterprise CAs), with
  001 to 090 also run on Windows Server 2022. Interactive sample HTML reports are included in
  `docs/sample-reports/`. See `TESTING.md` for the full enterprise lab validation guide.
