# Testing the pack on a lab forest

The 100 checks have passed unit tests on mocked data. Checks 001 to 090 have run on a domain with one
Windows Server 2022 domain controller and no certification authority. Checks 001 to 109 have run on the
three domains of a vulnerable lab (GOAD): a forest root and its child on Windows Server 2019, and a
second forest on Windows Server 2016, both forests with an enterprise root CA. A domain administrator
read each domain. No check ended with an error, and three gave a wrong result, which is fixed (001, 014
and 089). Check 110 has run on the second forest only, and 111 on the child domain and the second
forest. These runs replace none of the runs below. Do them before any release. It takes one person and
five virtual machines, or six with run K, and more than a week in all, because one check ignores objects
younger than 7 days.

Use a forest you can wipe. Never make the changes of run I, or run a tool that fills a directory with
test objects, against a real domain.

The Active Directory commands below follow Microsoft's documentation but have not been run yet. If one
does not work as written, note it with the results.

## What the runs must prove

1. Every check runs on real data: each result is `Passed`, `Failed` or `Skipped` with a reason, and
   none is `Error` or `NotRun`.
2. A default installation gives no false alarm: the results match the
   [table of expected results](#expected-results-on-a-default-installation).
3. A change that should make a check fail does (run I).
4. Missing read access never gives a pass that an administrator's run contradicts (run C).
5. The pack reads over LDAPS and StartTLS, with paging, without a credential, and says as which
   identity it read (runs D to H and J).
6. The run time and the memory are known for a large domain (run J).

## Set up the lab

| Machine | Role |
| --- | --- |
| `DC01` | First domain controller of the forest root `lab.local`, with DNS |
| `SRV01` | Member server of `lab.local`, later the enterprise CA |
| `RODC01` | Read-only domain controller (RODC) of `lab.local` |
| `DC02` | Domain controller of the child domain `child.lab.local`, with DNS |
| `WIN01` | The runner: member of `lab.local`, with PowerShell 7.4 or later |

Optional: a Linux machine with PowerShell 7.4 or later, for runs G and H, and `DC03`, the domain
controller of a second child domain `child2.lab.local`, for run K.

Use Windows Server 2022 or 2025 for the servers (evaluation editions are fine) and note which one. The
expected results differ on Windows Server 2016. Keep the default values of every wizard.

1. On `DC01`, create the forest:

   ```powershell
   Install-WindowsFeature -Name AD-Domain-Services -IncludeManagementTools
   Install-ADDSForest -DomainName lab.local -InstallDns
   ```

2. Point the other machines to `DC01` for DNS. Join `SRV01`, `RODC01` and `WIN01` to `lab.local`.

3. On `DC02`, create the child domain. `LAB\Administrator` is a member of Enterprise Admins:

   ```powershell
   Install-WindowsFeature -Name AD-Domain-Services -IncludeManagementTools
   Install-ADDSDomain -NewDomainName child -ParentDomainName lab.local -DomainType ChildDomain `
       -InstallDns -Credential (Get-Credential 'LAB\Administrator')
   ```

   Do the same on `DC03` with `-NewDomainName child2`, if you do run K.

4. On `RODC01`, add the read-only domain controller:

   ```powershell
   Install-WindowsFeature -Name AD-Domain-Services -IncludeManagementTools
   Install-ADDSDomainController -DomainName lab.local -ReadOnlyReplica `
       -SiteName Default-First-Site-Name -InstallDns -Credential (Get-Credential 'LAB\Administrator')
   ```

5. On `SRV01`, signed in as `LAB\Administrator`, create the enterprise CA. The domain controllers
   enroll for the certificates that LDAPS and StartTLS need.

   ```powershell
   Install-WindowsFeature -Name ADCS-Cert-Authority -IncludeManagementTools
   Install-AdcsCertificationAuthority -CAType EnterpriseRootCA -KeyLength 2048 `
       -HashAlgorithmName SHA256
   ```

   Run `certutil -pulse` on the domain controllers, or restart them. Then check from `WIN01` that
   `Test-NetConnection dc01.lab.local -Port 636` succeeds, and the same for `dc02.child.lab.local`.

6. On `DC01`, create the low-privilege reader, an ordinary user without any extra group:

   ```powershell
   New-ADUser -Name t-reader -Enabled $true -AccountPassword (Read-Host -AsSecureString)
   ```

7. On `WIN01`, for each account that runs the pack, install the Maester version CI uses and get the
   pack at the commit you test:

   ```powershell
   Install-Module -Name Maester -RequiredVersion 3.0.0 -Scope CurrentUser
   git clone https://github.com/agnivesh/maester-pack-ANSSI-AD.git
   git -C maester-pack-ANSSI-AD rev-parse HEAD   # note this commit for the report
   Import-Module -Name Maester -RequiredVersion 3.0.0
   Test-MtPack -Path ./maester-pack-ANSSI-AD/pack   # must be valid, with risk Low
   ```

Wait at least an hour after the last installation, so that replication and the SDProp process have run.
Then take snapshots of all machines together, powered off. This state is called **clean** below.

## Run the pack

Start a new PowerShell session for each run, so that one connection does not carry into the next.
Set `$run` to the name of the run, and use the `Connect-Maester` line of that run.

```powershell
$run = 'A'
Import-Module -Name Maester -RequiredVersion 3.0.0
Connect-Maester -Service ActiveDirectory -ActiveDirectoryServer dc01.lab.local
$results = Invoke-MtTest -Path ./maester-pack-ANSSI-AD/pack
$results | Group-Object -Property Result -NoElement
$results | Select-Object Id, Result, Title | Format-Table -AutoSize
$results | Select-Object Id, Title, Result,
    @{ Name = 'Detail'; Expression = { $_.ResultDetail.TestResult } },
    @{ Name = 'SkippedReason'; Expression = { $_.ResultDetail.SkippedReason } } |
    ConvertTo-Json -Depth 4 | Set-Content -Path "./run-$run.json"
```

| Run | Where and as whom | What it proves |
| --- | --- | --- |
| A | Forest root, `LAB\Administrator` | No false alarm in a forest root with a CA and an RODC |
| B | Child domain, `CHILD\Administrator` | No false alarm in a child domain, and what it cannot check |
| C | Both domains, `LAB\t-reader` | An ordinary reader gets no false pass |
| D | Forest root, LDAPS | Port 636 works |
| E | Forest root, StartTLS | Port 389 with StartTLS works |
| F | Forest root, `LAB\t-reader` with an administrator's credential | The pack names the credential and does not use it |
| G | Forest root, from Linux | The pack reads with a Kerberos ticket |
| H | Forest root, certificate not trusted | The certificate check follows Maester |
| I | Forest root, after each change | Each weakness is found |
| J | Forest root with many objects | Paging, run time and memory |
| K | All domains, with members across domains | What the pack says about members it cannot follow |

### Runs A and B: the clean forest

Do both within 7 days of the installation. Run A uses the command above. For run B, sign in as
`CHILD\Administrator` and connect to the child domain. Every pass and every failure of the checks of
privileged accounts must say there that the Enterprise Admins of the forest root were not checked:

```powershell
Connect-Maester -Service ActiveDirectory -ActiveDirectoryServer dc02.child.lab.local
```

Compare every result with the [expected results](#expected-results-on-a-default-installation). This
comparison matters most. A failure that the table does not list is a false alarm of the pack or a wrong
row in the table: look at the object the result names before you decide which.

Repeat both 8 days or more after the installation. Only then does MP.ANSSI.058 judge the owners of the
objects that the installation created.

### Run C: the ordinary reader

Sign in as `LAB\t-reader` and repeat runs A and B, as `C-root` and `C-child`. Compare each result with
that of the administrator:

- the same result, or `Skipped` with a reason, is right;
- `Passed` where the administrator's run says `Failed` is a bug, unless the page of the check states
  that limit;
- `Failed` where the administrator's run says `Passed`: find out what the reader could not read.

Expected differences: MP.ANSSI.025 is skipped, because by default an ordinary account cannot read the
permissions of the DPAPI backup keys. MP.ANSSI.050 is skipped, because it cannot read the fine-grained
password policies. MP.ANSSI.026 is skipped once a KDS root key exists. Whether the reader can read the
lists of the RODC (052, 065, 066) and the DNS objects (014, 029): to be found out in the lab.

By default every authenticated user can read the class of the objects that 004, 012, 014, 057 and 072
read, so none of these may be skipped for the reader because of objects that hide their class.

On the clean forest, MP.ANSSI.058 must not be skipped for the reader because of objects "not assessed".

### Runs D to F: connection modes

```powershell
# D: LDAPS on port 636
Connect-Maester -Service ActiveDirectory -ActiveDirectoryServer dc01.lab.local `
    -ActiveDirectoryTlsMode Ldaps

# E: StartTLS on port 389
Connect-Maester -Service ActiveDirectory -ActiveDirectoryServer dc01.lab.local `
    -ActiveDirectoryTlsMode StartTls

# F: signed in as LAB\t-reader, with the credential of LAB\Administrator
Connect-Maester -Service ActiveDirectory -ActiveDirectoryServer dc01.lab.local `
    -ActiveDirectoryCredential (Get-Credential)
```

The verdicts of runs D and E must equal those of run A. The result of MP.ANSSI.031 says "were read by
the pack as", then the identity, the domain controller, and "over Ldaps" or "over StartTls".

In run F, MP.ANSSI.031 says that the pack "cannot use" the credential and names `LAB\t-reader`.
MP.ANSSI.050 is skipped: Maester can read the password policies, the pack cannot.

### Runs G and H: Linux, and a certificate that is not trusted

For run G, make the Linux machine trust the CA: on Debian or Ubuntu, copy its certificate as a `.crt`
file to `/usr/local/share/ca-certificates/` and run `sudo update-ca-certificates`. Get a ticket with
`kinit Administrator@LAB.LOCAL`, then connect:

```powershell
Connect-Maester -Service ActiveDirectory -ActiveDirectoryServer dc01.lab.local `
    -ActiveDirectoryCredential (Get-Credential) -ActiveDirectoryAuthMode Basic `
    -ActiveDirectoryTlsMode Ldaps
```

The pack reads as the user of the default ticket. Repeat the run after `kdestroy`: without a ticket,
MP.ANSSI.031 and 061 report the users as not assessed.

For run H, repeat run D on Windows and run G on Linux with `-ActiveDirectorySkipCertificateCheck`
added, on a runner that does not trust the CA. Name them `H-Windows` and `H-Linux`. On Windows the pack
skips the check too and reads the users. On Linux it cannot skip the check, so MP.ANSSI.031 reports the
users as not assessed. If Maester itself does not connect, note its error: the run then says nothing
about the pack.

### Run I: make the checks fail

Go back to the **clean** snapshots and create these objects on `DC01`:

```powershell
$password = Read-Host -AsSecureString
foreach ($name in 't-user', 't-priv', 't-print') {
    New-ADUser -Name $name -Enabled $true -AccountPassword $password
}
New-ADGroup -Name T-Nested -GroupScope Global
Add-ADGroupMember -Identity T-Nested -Members t-priv
Add-ADGroupMember -Identity 'Domain Admins' -Members T-Nested
Add-ADGroupMember -Identity 'Print Operators' -Members t-print
```

`t-user` is an ordinary account, `t-priv` is privileged through a nested group, and `t-print` through
an operator group. Wait an hour for SDProp and run the pack once, as a baseline. Then make the changes
below, from top to bottom. Several changes can share one run when they concern different checks. The
result must name the object you changed, and no other check may change its verdict without a reason.

| Change | Expected |
| --- | --- |
| `Set-ADUser t-user -Add @{'msDS-AllowedToDelegateTo'='cifs/srv01.lab.local'}` | 008 and 010 pass: an ordinary server |
| `Set-ADUser t-user -Add @{'msDS-AllowedToDelegateTo'='cifs/dc01.lab.local'}` | 008 fails, 010 passes |
| `Set-ADAccountControl t-user -TrustedToAuthForDelegation $true` | 010 fails too |
| `Set-ADAccountControl t-user -TrustedForDelegation $true` | 011 fails |
| `Set-ADComputer SRV01 -PrincipalsAllowedToDelegateToAccount t-user` | 009 passes: an ordinary server |
| `Set-ADComputer DC01 -PrincipalsAllowedToDelegateToAccount t-user` | 009 fails |
| `Set-ADAccountControl t-priv -PasswordNeverExpires $true -DoesNotRequirePreAuth $true -AllowReversiblePasswordEncryption $true` | 015, 018, 044 and 063 name `t-priv`, also after `Disable-ADAccount t-priv` |
| `Set-ADUser t-priv -ServicePrincipalNames @{Add='http/t-priv'}` | 034 and 057 fail |
| `Set-ADUser t-priv -Clear adminCount`, then run before the next SDProp | 051 fails with "not set" |
| `Add-ADGroupMember -Identity 'Protected Users' -Members t-priv` | 062 no longer names `t-priv` |
| `New-ADFineGrainedPasswordPolicy -Name T-Strong -Precedence 10 -MinPasswordLength 14 -MaxPasswordAge 365.00:00:00`, then `Add-ADFineGrainedPasswordPolicySubject -Identity T-Strong -Subjects t-priv` | 050 no longer names `t-priv` |
| `New-ADAuthenticationPolicySilo -Name T-Silo`, then `Grant-ADAuthenticationPolicySiloAccess -Identity T-Silo -Account t-priv` | 073 says that the silo of `t-priv` is not enforced |
| `Set-ADAuthenticationPolicySilo -Identity T-Silo -Enforce $true` | 073 says that `t-priv` is not assigned |
| `Set-ADAccountAuthenticationPolicySilo -Identity t-priv -AuthenticationPolicySilo T-Silo` | 073 no longer names `t-priv` |
| `Add-ADDomainControllerPasswordReplicationPolicy -Identity RODC01 -AllowedList t-print`, then `repadmin /rodcpwdrepl RODC01 DC01 "<DN of t-print>"` | 052 names `t-print`, and passes after a new password |
| `Add-ADDomainControllerPasswordReplicationPolicy -Identity RODC01 -AllowedList 'Domain Admins'` | 066 fails |
| Remove Account Operators from the denied list of `RODC01` | 065 fails |
| `Add-ADGroupMember -Identity 'Allowed RODC Password Replication Group' -Members t-user` | 067 fails |
| `Remove-ADGroupMember -Identity 'Denied RODC Password Replication Group' -Members 'Cert Publishers'` | 068 fails |
| `Add-ADGroupMember -Identity DnsAdmins -Members t-user` | 013 and 029 fail |
| `Add-DnsServerPrimaryZone -Name t.lab -ReplicationScope Domain -DynamicUpdate NonsecureAndSecure` | 014 fails |
| Add Anonymous Logon to Pre-Windows 2000 Compatible Access | 039 fails, 056 names it |
| Make two universal groups members of each other | 072 fails |
| `dsacls "CN=AdminSDHolder,CN=System,DC=lab,DC=local" /G "LAB\t-user:GA"` | 022 fails, and 033 after the next SDProp |
| `dsacls "DC=lab,DC=local" /G "LAB\t-user:CA;Replicating Directory Changes All"` | 027 fails |
| `dsacls "OU=Domain Controllers,DC=lab,DC=local" /G "LAB\t-user:WP;gPLink"` | 049 fails |
| `dsacls "CN=DC01,OU=Domain Controllers,DC=lab,DC=local" /G "LAB\t-user:GA"` | 023 fails |
| `Set-GPPermission -Name 'Default Domain Controllers Policy' -TargetName t-user -TargetType User -PermissionLevel GpoEditDeleteModifySecurity` | 030 fails |
| On a copy of the User certificate template: "Supply in the request" for the subject, Enroll for Domain Users, Full Control for `t-user` | 002 and 003 fail |
| Make `t-user` the owner of an organizational unit older than 7 days | 058 fails |
| Last: delete the computer account of `RODC01`, keep its `krbtgt_` account | 069 fails |
| `Set-ADComputer SRV01 -Add @{'msDS-KrbTgtLink'='<DN of the krbtgt_ account>'}` | 069 still fails, and the column Linked by names `SRV01` |

Some weaknesses need a lab that was switched off for a long time: a password older than 3 years (021),
a domain controller silent for 45 days (019, 020), a server silent for 90 days (046, 059). Note them as
not tested.

#### Objects that hide from the reader

Whoever controls an object can deny others the right to read its class. Go back to **clean**, make these
changes as `LAB\Administrator`, and run the pack as `LAB\t-reader`. Replace the names in angle brackets.

| Change | Expected for the reader |
| --- | --- |
| `dsacls "CN=<CA name>,CN=Certification Authorities,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local" /D "LAB\t-reader:RP;objectClass"` | 004 still judges its certificate |
| The same command with `cACertificate` instead of `objectClass` | 004 is skipped and counts the object |
| The first command on a display specifier, such as `CN=user-Display,CN=409,CN=DisplaySpecifiers,CN=Configuration,DC=lab,DC=local` | 012 is skipped and counts the object |
| The first command on the zone `DC=lab.local,CN=MicrosoftDNS,DC=DomainDnsZones,DC=lab,DC=local` | 014 is skipped and counts the object |
| The first command on a new user with a service principal name | 057 is skipped and counts the account |
| The first command on a new group that has a member | 072 is skipped and counts the group |
| `dsacls "CN=RODC01,OU=Domain Controllers,DC=lab,DC=local" /D "LAB\t-reader:RP"`: only the sites still show the RODC | 052, 065 and 066 are skipped, and 069 does not pass |
| The first command on the group DnsAdmins | 013 is skipped and names the group |
| Create the user `t-hide`, run `Add-ADGroupMember 'Domain Admins' -Members t-hide` and `Set-ADUser t-hide -Replace @{primaryGroupID=512}`, then the first command on `t-hide` | 031 and 061 fail and name `t-hide` |
| The first command on a new member of Domain Admins | 018, 021, 030, 032, 033, 034, 049, 051, 052 and 063 are skipped: the list of privileged accounts is incomplete |
| Put another member of Domain Admins in an enforced silo and assign it, as above, then use the first command on the silo | 073 fails for the other accounts and counts this one as not assessed |

#### List Object mode

Go back to **clean** and set `dSHeuristics` to `001`. In this mode an object can be hidden from a
search without a trace. Checks 001, 002, 003, 004, 006, 007, 008, 009, 010, 011, 012, 013, 014, 015,
018, 019, 020, 021, 024, 025, 026, 028, 029, 030, 031, 032, 033, 034, 035, 036, 037, 040, 041, 043,
044, 046, 047, 049, 050, 051, 052, 053, 054, 055, 057, 058, 059, 060, 061, 062, 063, 065, 066, 069,
070, 071, 072 and 073 must not pass any more, and those that are skipped must name the mode. The
same holds for the checks from 076 on whose page names List Object mode.

### Run J: a large domain

Fill `lab.local` to about 50,000 users with a loop of `New-ADUser`, or with a tool such as BadBlood. The
LDAP searches ask for 1000 entries per page, so paging needs more than 1000 users. Count them:

```powershell
$filter = '(&(objectCategory=person)(objectClass=user))'
(Get-ADObject -LDAPFilter $filter -ResultSetSize $null | Measure-Object).Count
```

- The number of user accounts in the result of MP.ANSSI.031 must equal this count.
- Time the whole run with `Measure-Command`, and note the peak memory of the `pwsh` process.
- Time MP.ANSSI.033, 049, 057, 058 and 072 alone: 058 reads every object of the domain, 033 and 049 read
  the objects of privileged accounts. For one check, give its file:
  `Invoke-MtTest -Path ./maester-pack-ANSSI-AD/pack/tests/Test.MP.ANSSI.058.ps1`.

### Run K: members from other domains

Go back to **clean**. Create the user `t-child` in `child.lab.local` and the user `t-other` in
`child2.lab.local`, make the changes below one after the other, and run the pack in the domain named in
the second column, as its administrator. "The nine checks" are 018, 021, 030, 032, 033, 034, 049, 051 and
063, which pass there on the clean forest.

| Change | Run in | Expected |
| --- | --- | --- |
| None | `child2.lab.local` | The same results as run B |
| Add `t-other` to Administrators of `child.lab.local` | `child.lab.local` | The nine checks are skipped and name the member |
| Remove `t-other`, then rename Enterprise Admins in the root | `child.lab.local` | The nine checks pass: the group is recognized by its SID |
| Add `t-child` to Enterprise Admins | `lab.local` | The nine checks and 052 are skipped and name the member |
| Then give `t-child` full control of the domain controller object of `DC02` | `child.lab.local` | 023 passes: the pack sees that `t-child` is in Enterprise Admins of the root |
| Remove `t-child` from Enterprise Admins | `child.lab.local` | 023 fails |

For the fifth row `DC02` must be a global catalog, which it is by default.

## Expected results on a default installation

The table describes runs A and B on the **clean** forest, less than 7 days old, read by an
administrator of the domain. The forest root holds the CA and the RODC; the child domain has neither.
"To be found out" means that neither the page of the check nor Microsoft's documentation settles the
result.

Some checks fail on a default installation, and that is right: ANSSI asks for more than the defaults
give. In both domains these are 015, 016, 040, 041, 050, 062, 073, 075 and, in the first 30
days, 076. In the domain of the CA, 056
fails too. On Windows Server 2016, 038 fails too.

| Test | Forest root | Child domain | Why |
| --- | --- | --- | --- |
| 001 | Pass | Skip | The default rights of an enterprise root CA are expected: its server on the objects of the CA, and Cert Publishers on the AIA and CDP containers and on the object of the CA below Certification Authorities. Seen on Windows Server 2016 and 2019. Child: the server of a CA in the root domain is not among the computers Maester collects, so it cannot be recognized. |
| 002 | Pass | Pass | The default permissions of the templates give no finding. |
| 003 | Pass | Pass | No default template combines a name from the requester, a logon usage and enrollment by ordinary accounts. |
| 004 | Pass | Pass | The setup above creates the CA with RSA 2048 and SHA-256. A CA created with SHA-1 fails. |
| 005 | Pass | Pass | The objects are readable. Child: the result says that Schema Admins and Enterprise Admins were not checked. |
| 006 | Pass | Pass | `userAccountControl` is 0x82000 on a writable domain controller and 0x5001000 on an RODC. |
| 007 | Pass | Pass | Windows Server 2019, 2022 and 2025 are supported. Windows Server 2016 fails from 2027-01-13. |
| 008 | Pass | Pass | No account has constrained delegation, so the list of privileged accounts is not needed. |
| 009 | Pass | Pass | No object has resource-based delegation, so the list of privileged accounts is not needed. |
| 010 | Pass | Pass | No account has constrained delegation. |
| 011 | Pass | Pass | Only writable domain controllers are trusted for unconstrained delegation. |
| 012 | To be found out | To be found out | No documentation lists the default menu entries. Pass when none of them names a network path. |
| 013 | Pass | Pass | DnsAdmins is empty and its default permissions give no finding. |
| 014 | Pass | Pass | Zones stored in Active Directory accept only secure updates by default. The domain controller must hold both DNS partitions, else the test is skipped. |
| 015 | Fail | Fail | MS-SAMR 3.1.4.2 gives the built-in Administrator a password that never expires. Note what the lab shows: without that option both pass. |
| 016 | Fail | Fail | `dSHeuristics` is not set, so the two settings of KB5008383 are not explicitly 1. Severity Low. |
| 017 | Pass | Pass | A new forest on Windows Server 2016 or later has the functional level Windows Server 2016 or higher. |
| 018 | Pass | Pass | All default accounts require preauthentication. Child: the result says that the Enterprise Admins of the root were not checked. |
| 019 | Pass | Pass | The passwords are new. A lab that was switched off for more than 45 days fails. |
| 020 | To be found out | To be found out | Pass when every domain controller has a `lastLogonTimestamp`; skipped while one has none, which is possible just after its installation. |
| 021 | Pass | Pass | The passwords are new. Child: see 018. |
| 022 | Pass | Pass | The default permissions of AdminSDHolder give no finding. |
| 023 | Pass | Pass | The default permissions of a computer object give no finding when an administrator created it. For an RODC: to be found out. |
| 024 | Pass | Pass | The default permissions of the DFSR objects give no finding. An RODC may have rights below its own account. |
| 025 | Pass | Pass | Only Local System has rights of its own on the keys; the other rights are inherited from the domain root. |
| 026 | Pass | Pass | A forest without a KDS root key passes. Once a key exists, the child is skipped for an administrator of the child domain, who cannot read its permissions. |
| 027 | Pass | Pass | The default permissions of the roots give no finding. The domain controller must hold both DNS partitions, else the test is skipped. |
| 028 | Pass | Pass | The default permissions of the schema give no finding. |
| 029 | Pass | Pass | DnsAdmins has rights by default, which are not reported while the group is empty. |
| 030 | Pass | Pass | The default policies are controlled by administrators. Child: see 018. |
| 031 | Pass | Pass | All primary groups are the defaults. Guest has 514, which is accepted. |
| 032 | Pass | Pass | Administrator and the domain controllers are not counted, so the count is far below 50. Child: see 018; its count leaves out the Enterprise Admins of the root. |
| 033 | Pass | Pass | The permissions come from AdminSDHolder. Child: see 018. |
| 034 | Pass | Pass | Administrator has no service principal name. Child: see 018. |
| 035 | Pass | Pass | The only trust is the one between the two domains, inside the forest. |
| 036 | Pass | Skip | There is no forest trust. Child: assessed in the forest root domain only. |
| 037 | Pass | Pass | No account is older than a year. |
| 038 | Pass | Pass | Revision 16 or higher. A domain created with Windows Server 2016 is at revision 15 and fails. |
| 039 | Pass | Pass | The only default member is Authenticated Users. |
| 040 | Fail | Fail | The domain controllers also support RC4 (value 28), or have no value, which fails too. Note the value the lab shows, above all on Windows Server 2025. |
| 041 | Fail | Fail | Two default accounts, Administrator and Guest, have a password that never expires, and so has the `krbtgt_` account of each RODC. That is more than 10% until the domain has about 20 user accounts, or 30 with one RODC. |
| 042 | Pass | Pass | Guest is disabled. |
| 043 | Pass | Pass | No default account is limited to DES. |
| 044 | Pass | Pass | No default account has preauthentication switched off. |
| 045 | Pass | Pass | The password of krbtgt is as old as the domain. A domain older than a year fails. |
| 046 | Pass | Skip | The CA server is the only member server and its password is new. Child: no member server. |
| 047 | Skip | Skip | No cluster. |
| 048 | Pass | Pass | A new domain has no managed service account; the pack searches for them itself. |
| 049 | Pass | Pass | The default permissions of organizational units and sites give no finding. Child: see 018. |
| 050 | Fail | Fail | The default domain policy asks for 7 characters; ANSSI asks for 8. |
| 051 | Pass | Pass | Administrator has `adminCount` 1 once SDProp has run (every 60 minutes). Child: see 018. |
| 052 | Pass | Pass | The RODC caches only its own secrets. Child: no RODC. |
| 053 | Pass | Pass | No SID history. |
| 054 | Pass | Pass | A new domain replicates SYSVOL with DFSR and has no NTFRS member objects. |
| 055 | Pass | Pass | The trust passwords are new. |
| 056 | Fail | Pass | AD CS setup adds the CA server to Pre-Windows 2000 Compatible Access, so the domain of the CA fails. A domain without an enterprise CA passes: the only default member is Authenticated Users. |
| 057 | Pass | Pass | No user account has a service principal name except the krbtgt accounts, which are left out. |
| 058 | Pass | Pass | In the first 7 days only: newer objects are not judged. After that: to be found out. The default objects should belong to Domain Admins, Enterprise Admins, Administrators or SYSTEM. |
| 059 | To be found out | Skip | The CA server is the only member server. Pass when it has a `lastLogonTimestamp`, else skipped. Child: no member server. |
| 060 | Pass | Skip | See 046. |
| 061 | Pass | Pass | See 031. |
| 062 | Fail | Fail | Administrator is not a member of Protected Users. |
| 063 | Pass | Pass | Administrator does not store its password this way. Child: see 018. |
| 064 | Pass | Pass | The domain policy does not store passwords with reversible encryption. |
| 065 | Pass | Pass | RODC setup denies Administrators, the Server, Account and Backup Operators and the Denied RODC group. Child: no RODC. |
| 066 | Pass | Pass | RODC setup allows only the Allowed RODC group, which is accepted. Child: no RODC. |
| 067 | Pass | Pass | The group is empty by default. |
| 068 | Pass | Pass | The group has its default members. Child: they include Schema Admins and Enterprise Admins of the root, which the lab must confirm. |
| 069 | Pass | Pass | The RODC links to its `krbtgt_` account. Child: no such account. |
| 070 | Pass | Pass | No SID history. |
| 071 | Pass | Pass | Delegation is not explicitly allowed on the trust inside the forest. |
| 072 | Pass | Pass | The default groups have no loop. |
| 073 | Fail | Fail | A new forest has no authentication policy silo. |
| 074 | Pass | Pass | Microsoft switches this on in new domains at the functional level Windows Server 2016. A domain raised from a lower level fails. |
| 075 | Fail | Fail | `ms-DS-MachineAccountQuota` is 10 by default. |
| 076 | Fail | Fail | The built-in administrator was used to build the domain. Passes when it was not used for 30 days. |
| 077 | Pass | Pass | No privileged group has a member from outside the forest. |
| 078 | Pass | Pass | No such member. Child: Enterprise Admins of the forest root is a default member of Administrators and is left out. |
| 079 | Pass | Pass | The only member of Group Policy Creator Owners is the built-in administrator, and Hyper-V Administrators is empty. |
| 080 | Pass | Pass | No privileged account has a logon script. |
| 081 | Pass | Pass | Only protected accounts have `adminCount` 1. |
| 082 | Pass | Pass | No password is older than 3 years. The result counts accounts with `pwdLastSet` 0, such as Guest. |
| 083 | Pass | Pass | No account has the flag. |
| 084 | Pass | Pass | The clocks must be synchronized. |
| 085 | Pass | Pass | One zone per name. `RootDNSServers` can be stored twice and is not counted. |
| 086 | Pass | Pass | The default permissions of the partition roots give no finding. |
| 087 | Pass | Pass | AdminSDHolder is protected from inheritance. |
| 089 | Pass | Pass | The result names the group managed service account class as a default that was left out. Windows Server 2025: to be found out, because the possible superiors of its delegated managed service account class are not documented. |
| 090 | Pass | Pass | No menu entry of the default display specifiers runs a script. |
| 101 | Pass | Pass | Windows Server 2022: not applicable, the schema has no such class. Windows Server 2025: no right outside the privileged set. |
| 102 | Pass | Pass | No account has constrained delegation. |
| 103 | Pass | Pass | No issuance policy is linked to a group. Skipped if a default OID object returns no policy OID: to be found out. |
| 104 | Pass | Pass | No default template for any purpose is left to this check: `SubCA`, `CA` and `CrossCA` belong to 003. |
| 105 | Pass | Pass | Ordinary accounts cannot enroll in the enrollment agent templates, and no CA publishes them. |
| 106 | Pass | Pass | No enabled account has the flag. |
| 107 | Pass | Pass | No account of seamless single sign-on. |
| 108 | Pass | Pass | Needs an administrator. A key that a domain controller registered for itself is only listed. |
| 109 | Pass | Pass | Without the LAPS schema extension there is nothing to judge. Windows Server 2025: to be found out. |
| 110 | Pass | Pass | Only administrators may enroll in the version 1 templates that let the requester name the certificate. |
| 111 | Pass | Pass | The permissions of a new domain have no entry for Anonymous Logon. |

In a child domain, the pack recognizes the Enterprise Admins of the root by their SID. When the domain
controller does not return that SID, the list of privileged accounts is incomplete, and 018, 021, 030,
032, 033, 034, 049, 051 and 063 are skipped instead.

## Questions only the lab can answer

Note the answer to each, also when the check gave the expected result.

- 001: which objects below `CN=Public Key Services` give rights to the computer account of the CA? Are
  `NTAuthCertificates`, `CN=AIA` or `CN=CDP` among them?
- 022 to 030, 033 and 049: the unit tests use permissions written from Microsoft's documentation. Does
  any real default entry give a finding?
- 022, 023 and 033: does the schema object of `msDS-KeyCredentialLink` have an `attributeSecurityGUID`?
- 023 and 024: do the objects of the RODC give a finding?
- 025 and 026: which groups can read the key objects?
- In the child domain, does the domain controller return the SID behind `member` of Administrators and
  behind `nCName` of the cross-reference of the root? Does it also when it is not a global catalog, and
  for the ordinary reader?
- 004: can an administrator and the ordinary reader read `CN=Public Key Services` in a forest that never
  had a CA?
- 040: what is the value of `msDS-SupportedEncryptionTypes` on each domain controller?
- 050 and 052: do `msDS-ResultantPSO` and `msDS-RevealedList` come back from a search of the domain
  with a filter, as the pack reads them? Also when the revealed list is long?
- 056: is the CA server also in the group of the child domain?
- 068: does the Denied RODC Password Replication Group of the child domain hold Schema Admins and
  Enterprise Admins of the root by default? Microsoft lists both as default members, but does not name
  child domains.
- 013: does a search for `(sAMAccountName=DnsAdmins)` return the group when it hides its class?
- 057 and 072: how long do they take in run J? 057 reads every account with a service principal name,
  computers included, and 072 searches for `(member=*)`. A request stops after two minutes.
- 058 and 072: does a search for `(!(objectClass=top))` return the objects that hide their class? It
  could replace slower searches.
- 003, 103 to 105 and 110: do the default templates return `revision`, `flags` and the schema version, and
  who may enroll in them?
- 103: does every default object below `CN=OID` return `msPKI-Cert-Template-OID`?
- 089, 101 and 109: what do they say on a Windows Server 2025 schema?
- 108: does `tokenGroups` of the root DSE hold the administrator groups when the run is not elevated?
- 065, 066 and 069: do they pass with the RODC of the default installation? Does an RODC account created
  in advance, before a server uses it, have the flag `PARTIAL_SECRETS_ACCOUNT` (0x4000000) in
  `userAccountControl`?

## What to send back

- The commit, the Maester version (`Get-Module Maester`) and the Windows version of each domain
  controller.
- The JSON file of each run. For run I, one file per step with the list of changes it contains.
- The differences from the expected results, the answers to the questions above, the times and the
  memory of run J, and the list of runs you could not do.

The files name the accounts, groups and servers they read. Never publish the results of a real domain.
