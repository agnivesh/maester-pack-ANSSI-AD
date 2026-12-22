BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPrivilegedFixture.ps1"
    . "$PSScriptRoot/AnssiDescriptorFixture.ps1"

    Import-AnssiPackFile -Path "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.115.ps1"

    function Test-MtAnssiAdDcSyncServicePrincipalName {
        InModuleScope Maester { Test-MtAnssiAdDcSyncServicePrincipalName }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }

    $script:getChanges = '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'
    $script:getChangesAll = '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'
    $script:getChangesFiltered = '89e95b76-444d-4c62-991a-0facbeda640c'

    function Get-DcSyncUser {
        param(
            [string] $Name = 'alice',
            [string] $Rid = '1100',
            [string[]] $Spn = @(),
            [bool] $Enabled = $true,
            [int] $PrimaryGroupId = 513
        )
        Get-FixtureObject -Name $Name -Rid $Rid -Extra @{
            ServicePrincipalName = [string[]]$Spn
            Enabled              = $Enabled
            PrimaryGroupId       = $PrimaryGroupId
        }
    }

    function Use-DcSyncAd {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', '',
            Justification = 'The mocks use the parameters through GetNewClosure.')]
        param(
            [object[]] $User = @(Get-DcSyncUser),
            [object[]] $Computer = @(Get-FixtureObject -Name 'DC1' -Rid '1000' -Extra @{
                    PrimaryGroupId       = 516
                    UserAccountControl   = 532480
                    ServicePrincipalName = [string[]]@('ldap/dc1.contoso.com')
                }),
            [object[]] $Group = @(Get-FixtureGroup),
            [hashtable] $Member = @{ 'Domain Admins' = @('alice') },
            [hashtable] $MemberOf = @{},
            [hashtable] $PrimaryGroup = @{},
            [hashtable[]] $Ace = @(
                @{ Type = 0; Sid = 'S-1-5-9'; Flags = 0; Mask = 0x100 }
                @{ Type = 0; Sid = 'S-1-5-18'; Flags = 0; Mask = 0x10000000 }
                @{ Type = 0; Sid = "$script:domainSid-512"; Flags = 0; Mask = 0x100 }
                @{ Type = 0; Sid = 'S-1-5-32-544'; Flags = 0; Mask = 0x100 }
                @{ Type = 5; Sid = "$script:domainSid-516"; Flags = 0; Mask = 0x100
                    ObjectType = $script:getChanges }
            ),
            [string] $DsHeuristics = '000',
            [object[]] $ServiceAccount = @(),
            [switch] $ChildDomain,
            [switch] $NoDescriptor,
            [switch] $DomainReadThrows
        )

        $extra = @{
            RootDSE = [PSCustomObject]@{
                DefaultNamingContext       = 'DC=contoso,DC=com'
                RootDomainNamingContext    = 'DC=root,DC=com'
                ConfigurationNamingContext = 'CN=Configuration,DC=root,DC=com'
            }
            Configuration   = [PSCustomObject]@{ DsHeuristics = $DsHeuristics }
            ServiceAccounts = $ServiceAccount
        }
        if ($ChildDomain) {
            Use-ChildAd -Privileged @{
                User = $User; Computer = $Computer; Group = $Group
                Member = $Member; PrimaryGroup = $PrimaryGroup; Extra = $extra
            }
        } else {
            Use-PrivilegedAd -User $User -Computer $Computer -Group $Group -Member $Member `
                -MemberOf $MemberOf -PrimaryGroup $PrimaryGroup -Extra $extra
        }

        $attr = @{ name = @('contoso'); objectClass = @('top', 'domain', 'domainDNS') }
        if (-not $NoDescriptor) {
            $attr['nTSecurityDescriptor'] = @(, (ConvertTo-BinaryDescriptor -Ace $Ace))
        }
        $domainRow = @([PSCustomObject]@{
                DistinguishedName = 'DC=contoso,DC=com'
                Attribute         = $attr
            })
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Scope -eq 'Base' -and $SearchBase -eq 'DC=contoso,DC=com'
        } -MockWith ({
                if ($DomainReadThrows) { throw 'LDAP read failed' }
                $domainRow
            }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdDcSyncServicePrincipalName' {
    BeforeEach { Initialize-PrivilegedTest }

    Context 'verdict' {
        It 'passes on a default domain with DCs, S-1-5-9, and krbtgt' {
            $krbtgt = Get-DcSyncUser -Name 'krbtgt' -Rid '502' -Spn 'kadmin/changepw'
            $alice = Get-DcSyncUser -Name 'alice' -Rid '1100'
            Use-DcSyncAd -User @($alice, $krbtgt) -Member @{
                'Domain Admins'      = @('alice')
                'Domain Controllers' = @('DC1')
            }

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeTrue
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'No user account with DCSync permissions'
            }
        }

        It 'fails when a user in Domain Admins has an SPN' {
            $alice = Get-DcSyncUser -Name 'alice' -Rid '1100' -Spn 'MSSQLSvc/sql1.contoso.com'
            Use-DcSyncAd -User @($alice)

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeFalse
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 user account\(s\) with DCSync permissions' -and
                $Result -match '\| alice \|' -and
                $Result -match 'MSSQLSvc/sql1\.contoso\.com'
            }
        }

        It 'fails when a user has direct Get-Changes and Get-Changes-All ACEs and an SPN' {
            $svc = Get-DcSyncUser -Name 'svc_sync' -Rid '1105' -Spn 'http/sync.contoso.com'
            $ace = @(
                @{ Type = 5; Sid = "$script:domainSid-1105"; Flags = 0; Mask = 0x100
                    ObjectType = $script:getChanges }
                @{ Type = 5; Sid = "$script:domainSid-1105"; Flags = 0; Mask = 0x100
                    ObjectType = $script:getChangesAll }
            )
            Use-DcSyncAd -User @(Get-DcSyncUser), $svc -Ace $ace

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeFalse
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\| svc\\_sync \|' -and $Result -match 'Direct ACE'
            }
        }

        It 'fails when a user with an SPN is in a nested group with DCSync rights' {
            $svc = Get-DcSyncUser -Name 'svc_nested' -Rid '1106' -Spn 'cifs/app1'
            $g1 = Get-FixtureObject -Name 'RepGroup1' -Rid '1201'
            $g2 = Get-FixtureObject -Name 'RepGroup2' -Rid '1202'
            $groups = @(Get-FixtureGroup) + $g1 + $g2
            $ace = @(
                @{ Type = 5; Sid = "$script:domainSid-1201"; Flags = 0; Mask = 0x100
                    ObjectType = $script:getChanges }
                @{ Type = 5; Sid = "$script:domainSid-1201"; Flags = 0; Mask = 0x100
                    ObjectType = $script:getChangesAll }
            )
            Use-DcSyncAd -User @(Get-DcSyncUser), $svc -Group $groups -Ace $ace -Member @{
                'Domain Admins' = @('alice')
                'RepGroup1'     = @('RepGroup2')
                'RepGroup2'     = @('svc_nested')
            }

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeFalse
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\| svc\\_nested \|' -and $Result -match 'RepGroup1'
            }
        }

        It 'fails when a user with an SPN has primaryGroupID of a DCSync group' {
            $svc = Get-DcSyncUser -Name 'svc_pg' -Rid '1107' -Spn 'http/pg.contoso.com' `
                -PrimaryGroupId 1201
            $g1 = Get-FixtureObject -Name 'RepPrimary' -Rid '1201'
            $groups = @(Get-FixtureGroup) + $g1
            $ace = @(
                @{ Type = 5; Sid = "$script:domainSid-1201"; Flags = 0; Mask = 0x100
                    ObjectType = $script:getChanges }
                @{ Type = 5; Sid = "$script:domainSid-1201"; Flags = 0; Mask = 0x100
                    ObjectType = $script:getChangesAll }
            )
            Use-DcSyncAd -User @(Get-DcSyncUser), $svc -Group $groups -Ace $ace `
                -PrimaryGroup @{ 'svc_pg' = 1201 }

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeFalse
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\| svc\\_pg \|' -and $Result -match 'RepPrimary'
            }
        }

        It 'fails for split-group DCSync across two groups' {
            $svc = Get-DcSyncUser -Name 'svc_split' -Rid '1108' -Spn 'http/split.contoso.com'
            $gA = Get-FixtureObject -Name 'GroupA' -Rid '1201'
            $gB = Get-FixtureObject -Name 'GroupB' -Rid '1202'
            $groups = @(Get-FixtureGroup) + $gA + $gB
            $ace = @(
                @{ Type = 5; Sid = "$script:domainSid-1201"; Flags = 0; Mask = 0x100
                    ObjectType = $script:getChanges }
                @{ Type = 5; Sid = "$script:domainSid-1202"; Flags = 0; Mask = 0x100
                    ObjectType = $script:getChangesAll }
            )
            Use-DcSyncAd -User @(Get-DcSyncUser), $svc -Group $groups -Ace $ace -Member @{
                'Domain Admins' = @('alice')
                'GroupA'        = @('svc_split')
                'GroupB'        = @('svc_split')
            }

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeFalse
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\| svc\\_split \|'
            }
        }

        It 'fails for a disabled user account with DCSync permissions and an SPN' {
            $alice = Get-DcSyncUser -Name 'alice' -Rid '1100' -Spn 'http/disabled' `
                -Enabled $false
            Use-DcSyncAd -User @($alice)

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeFalse
        }

        It 'passes when a user with an SPN only has Get-Changes or Filtered-Set' {
            $svc = Get-DcSyncUser -Name 'svc_ro' -Rid '1109' -Spn 'http/ro.contoso.com'
            $ace = @(
                @{ Type = 5; Sid = "$script:domainSid-1109"; Flags = 0; Mask = 0x100
                    ObjectType = $script:getChanges }
                @{ Type = 5; Sid = "$script:domainSid-1109"; Flags = 0; Mask = 0x100
                    ObjectType = $script:getChangesFiltered }
            )
            Use-DcSyncAd -User @(Get-DcSyncUser), $svc -Ace $ace

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeTrue
        }

        It 'passes when Get-Changes-All is granted by an InheritOnly ACE' {
            $svc = Get-DcSyncUser -Name 'svc_inh' -Rid '1110' -Spn 'http/inh.contoso.com'
            $ace = @(@{ Type = 5; Sid = "$script:domainSid-1110"; Flags = 10; Mask = 0x100
                    ObjectType = $script:getChangesAll })
            Use-DcSyncAd -User @(Get-DcSyncUser), $svc -Ace $ace

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeTrue
        }

        It 'passes when an earlier Deny ACE cancels Get-Changes-All' {
            $svc = Get-DcSyncUser -Name 'svc_deny' -Rid '1111' -Spn 'http/deny.contoso.com'
            $ace = @(
                @{ Type = 6; Sid = "$script:domainSid-1111"; Flags = 0; Mask = 0x100
                    ObjectType = $script:getChangesAll }
                @{ Type = 5; Sid = "$script:domainSid-1111"; Flags = 0; Mask = 0x100
                    ObjectType = $script:getChanges }
                @{ Type = 5; Sid = "$script:domainSid-1111"; Flags = 0; Mask = 0x100
                    ObjectType = $script:getChangesAll }
            )
            Use-DcSyncAd -User @(Get-DcSyncUser), $svc -Ace $ace

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeTrue
        }

        It 'passes when a user with an SPN only has Get-Changes-All without Get-Changes' {
            $svc = Get-DcSyncUser -Name 'svc_allonly' -Rid '1112' -Spn 'http/all.contoso.com'
            $ace = @(@{ Type = 5; Sid = "$script:domainSid-1112"; Flags = 0; Mask = 0x100
                    ObjectType = $script:getChangesAll })
            Use-DcSyncAd -User @(Get-DcSyncUser), $svc -Ace $ace

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeTrue
        }

        It 'fails when a user with an SPN has direct GenericAll on domain root' {
            $svc = Get-DcSyncUser -Name 'svc_ga' -Rid '1113' -Spn 'http/ga.contoso.com'
            $ace = @(@{ Type = 0; Sid = "$script:domainSid-1113"; Flags = 0; Mask = 0x10000000 })
            Use-DcSyncAd -User @(Get-DcSyncUser), $svc -Ace $ace

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeFalse
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\| svc\\_ga \|' -and $Result -match 'GenericAll'
            }
        }

        It 'fails when a user with an SPN has direct AllExtendedRights on domain root' {
            $svc = Get-DcSyncUser -Name 'svc_aer' -Rid '1114' -Spn 'http/aer.contoso.com'
            $ace = @(@{ Type = 0; Sid = "$script:domainSid-1114"; Flags = 0; Mask = 0x100 })
            Use-DcSyncAd -User @(Get-DcSyncUser), $svc -Ace $ace

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeFalse
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\| svc\\_aer \|' -and $Result -match 'AllExtendedRights'
            }
        }

        It 'fails when Authenticated Users has DCSync rights and a user has an SPN' {
            $svc = Get-DcSyncUser -Name 'svc_auth' -Rid '1115' -Spn 'http/auth.contoso.com'
            $ace = @(
                @{ Type = 5; Sid = 'S-1-5-11'; Flags = 0; Mask = 0x100
                    ObjectType = $script:getChanges }
                @{ Type = 5; Sid = 'S-1-5-11'; Flags = 0; Mask = 0x100
                    ObjectType = $script:getChangesAll }
            )
            Use-DcSyncAd -User @(Get-DcSyncUser), $svc -Ace $ace

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeFalse
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\| svc\\_auth \|' -and $Result -match 'Authenticated Users'
            }
        }

        It 'fails when a user account with primaryGroupID 516 has DCSync rights and an SPN' {
            $svc = Get-DcSyncUser -Name 'svc_dcpg' -Rid '1116' -Spn 'http/dcpg.contoso.com' `
                -PrimaryGroupId 516
            $ace = @(@{ Type = 0; Sid = "$script:domainSid-516"; Flags = 0; Mask = 0x100 })
            Use-DcSyncAd -User @(Get-DcSyncUser), $svc -Ace $ace `
                -PrimaryGroup @{ 'svc_dcpg' = 516 }

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeFalse
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\| svc\\_dcpg \|'
            }
        }

        It 'passes when earlier Get-Changes-All Deny cancels GenericAll/AllExtendedRights' {
            $svcGa = Get-DcSyncUser -Name 'svc_ga_deny' -Rid '1118' -Spn 'http/gad.contoso.com'
            $svcAer = Get-DcSyncUser -Name 'svc_aer_deny' -Rid '1119' -Spn 'http/aerd.contoso.com'
            $ace = @(
                @{ Type = 6; Sid = "$script:domainSid-1118"; Flags = 0; Mask = 0x100
                    ObjectType = $script:getChangesAll }
                @{ Type = 0; Sid = "$script:domainSid-1118"; Flags = 0; Mask = 0x10000000 }
                @{ Type = 6; Sid = "$script:domainSid-1119"; Flags = 0; Mask = 0x100
                    ObjectType = $script:getChangesAll }
                @{ Type = 0; Sid = "$script:domainSid-1119"; Flags = 0; Mask = 0x100 }
            )
            Use-DcSyncAd -User @(Get-DcSyncUser), $svcGa, $svcAer -Ace $ace

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeTrue
        }

        It 'passes when a user or other-group Deny blocks a later group DCSync Allow' {
            $svcUserDeny = Get-DcSyncUser -Name 'svc_ud' -Rid '1120' -Spn 'http/ud.contoso.com'
            $svcGrpDeny = Get-DcSyncUser -Name 'svc_gd' -Rid '1121' -Spn 'http/gd.contoso.com'
            $gAllow = Get-FixtureObject -Name 'RepAllow' -Rid '1204'
            $gDeny = Get-FixtureObject -Name 'RepDeny' -Rid '1205'
            $groups = @(Get-FixtureGroup) + $gAllow + $gDeny
            $ace = @(
                @{ Type = 6; Sid = "$script:domainSid-1120"; Flags = 0; Mask = 0x100
                    ObjectType = $script:getChangesAll }
                @{ Type = 6; Sid = "$script:domainSid-1205"; Flags = 0; Mask = 0x100
                    ObjectType = $script:getChangesAll }
                @{ Type = 0; Sid = "$script:domainSid-1204"; Flags = 0; Mask = 0x10000000 }
            )
            Use-DcSyncAd -User @(Get-DcSyncUser), $svcUserDeny, $svcGrpDeny -Group $groups `
                -Ace $ace -Member @{
                    'Domain Admins' = @('alice')
                    'RepAllow'      = @('svc_ud', 'svc_gd')
                    'RepDeny'       = @('svc_gd')
                }

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeTrue
        }

        It 'passes when a security trustee group nests a distribution group with an SPN user' {
            $svc = Get-DcSyncUser -Name 'svc_dist' -Rid '1122' -Spn 'http/dist.contoso.com'
            $secGrp = Get-FixtureObject -Name 'RepSec' -Rid '1206'
            $distGrp = Get-FixtureObject -Name 'RepDist' -Rid '1207' -Extra @{
                GroupCategory = 'Distribution'
            }
            $groups = @(Get-FixtureGroup) + $secGrp + $distGrp
            $ace = @(@{ Type = 0; Sid = "$script:domainSid-1206"; Flags = 0; Mask = 0x10000000 })
            Use-DcSyncAd -User @(Get-DcSyncUser), $svc -Group $groups -Ace $ace -Member @{
                'Domain Admins' = @('alice')
                'RepSec'        = @('RepDist')
                'RepDist'       = @('svc_dist')
            }

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeTrue
        }

        It 'evaluates Domain Users and Users by effective membership rather than all users' {
            $nonMember = Get-DcSyncUser -Name 'svc_out' -Rid '1123' -Spn 'http/out.contoso.com' `
                -PrimaryGroupId 516
            $du = Get-FixtureObject -Name 'Domain Users' -Rid '513'
            $usersGrp = Get-FixtureObject -Name 'Users' -Rid 'S-1-5-32-545'
            $groups = @(Get-FixtureGroup) + $du + $usersGrp
            $ace = @(
                @{ Type = 0; Sid = "$script:domainSid-513"; Flags = 0; Mask = 0x100 }
                @{ Type = 0; Sid = 'S-1-5-32-545'; Flags = 0; Mask = 0x100 }
            )
            Use-DcSyncAd -User @(Get-DcSyncUser), $nonMember -Group $groups -Ace $ace `
                -PrimaryGroup @{ 'svc_out' = 516 } -Member @{
                    'Domain Admins' = @('alice')
                    'Users'         = @('Domain Users')
                }

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeTrue
        }

        It 'fails when Domain Users holds DCSync and an SPN user has primaryGroupID 513' {
            $member = Get-DcSyncUser -Name 'svc_du' -Rid '1124' -Spn 'http/du.contoso.com'
            $du = Get-FixtureObject -Name 'Domain Users' -Rid '513'
            $groups = @(Get-FixtureGroup) + $du
            $ace = @(@{ Type = 0; Sid = "$script:domainSid-513"; Flags = 0; Mask = 0x100 })
            Use-DcSyncAd -User @(Get-DcSyncUser), $member -Group $groups -Ace $ace

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeFalse
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\| svc\\_du \|' -and $Result -match 'Domain Users'
            }
        }

        It 'passes when Authenticated Users has DCSync and only krbtgt accounts have SPNs' {
            $krbtgt = Get-DcSyncUser -Name 'krbtgt' -Rid '502' -Spn 'kadmin/changepw'
            $rodcKrb = Get-DcSyncUser -Name 'krbtgt_12345' -Rid '1125' -Spn 'kadmin/changepw'
            $ace = @(@{ Type = 0; Sid = 'S-1-5-11'; Flags = 0; Mask = 0x10000000 })
            Use-DcSyncAd -User @(Get-DcSyncUser), $krbtgt, $rodcKrb -Ace $ace

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeTrue
        }

        It 'passes when a gMSA is in a replication group and no user has an SPN' {
            $gmsa = Get-FixtureObject -Name 'gmsa_sync$' -Rid '1117' -Extra @{
                ServicePrincipalName = [string[]]@('http/gmsa.contoso.com')
            }
            $g1 = Get-FixtureObject -Name 'RepGmsa' -Rid '1203'
            $groups = @(Get-FixtureGroup) + $g1
            $ace = @(@{ Type = 0; Sid = "$script:domainSid-1203"; Flags = 0; Mask = 0x100 })
            Use-DcSyncAd -User @(Get-DcSyncUser) -Group $groups -ServiceAccount @($gmsa) `
                -Ace $ace -Member @{
                    'Domain Admins' = @('alice')
                    'RepGmsa'       = @('gmsa_sync$')
                }

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeTrue
        }

        It 'passes in a child domain with Enterprise Admins ACE on the domain root' {
            $ace = @(
                @{ Type = 0; Sid = 'S-1-5-32-544'; Flags = 0; Mask = 0x100 }
                @{ Type = 0; Sid = "$script:forestSid-519"; Flags = 0; Mask = 0x10000000 }
            )
            Use-DcSyncAd -ChildDomain -Ace $ace

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeTrue
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'Enterprise Admins'
            }
        }

        It 'passes when only a non-DC computer account has DCSync permissions and an SPN' {
            $appServer = Get-FixtureObject -Name 'APP1' -Rid '1250' -Extra @{
                PrimaryGroupId       = 515
                UserAccountControl   = 4096
                ServicePrincipalName = [string[]]@('http/app1.contoso.com')
            }
            Use-DcSyncAd -User @(Get-DcSyncUser) -Computer @($appServer) -Member @{
                'Domain Admins' = @('alice', 'APP1')
            }

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeTrue
        }
    }

    Context 'fail-closed skips and completeness gaps' {
        It 'skips when the domain root DACL is unreadable' {
            Use-DcSyncAd -NoDescriptor

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'were not assessed'
            }
        }

        It 'skips when the domain root LDAP read throws' {
            Use-DcSyncAd -DomainReadThrows

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'LDAP read failed'
            }
        }

        It 'skips when a DCSync group has an unresolved member and zero findings' {
            Use-DcSyncAd -User @(Get-DcSyncUser) -Member @{
                'Domain Admins' = @('alice', 'CN=EA,CN=Users,DC=root,DC=com')
            }

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'could not be resolved'
            }
        }

        It 'skips when ListObject mode is enabled and zero findings exist' {
            Use-DcSyncAd -User @(Get-DcSyncUser) -DsHeuristics '001'

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'List Object'
            }
        }

        It 'skips when Domain Admins member attribute is unreadable' {
            Use-DcSyncAd -User @(Get-DcSyncUser) -Member @{ 'Domain Admins' = $null }

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'could not be resolved'
            }
        }

        It 'skips when the privileged list has a completeness gap' {
            $groups = @(Get-FixtureGroup | Where-Object { $_.Name -ne 'Print Operators' })
            Use-DcSyncAd -User @(Get-DcSyncUser) -Group $groups

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'privileged groups that the domain holds'
            }
        }

        It 'fails with a gap note when an unresolved member coexists with a finding' {
            $alice = Get-DcSyncUser -Name 'alice' -Rid '1100' -Spn 'http/alice.contoso.com'
            Use-DcSyncAd -User @($alice) -Member @{
                'Domain Admins' = @('alice', 'CN=EA,CN=Users,DC=root,DC=com')
            }

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeFalse
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'could not be resolved' -and $Result -match '\| alice \|'
            }
        }

        It 'fails with a gap note when a hidden-member custom DCSync group has memberOf' {
            $svc = Get-DcSyncUser -Name 'svc_hidden' -Rid '1130' -Spn 'http/hid.contoso.com'
            $custom = Get-FixtureObject -Name 'CustomRep' -Rid '1210'
            $groups = @(Get-FixtureGroup) + $custom
            $ace = @(@{ Type = 0; Sid = "$script:domainSid-1210"; Flags = 0; Mask = 0x100 })
            Use-DcSyncAd -User @(Get-DcSyncUser), $svc -Group $groups -Ace $ace -Member @{
                'Domain Admins' = @('alice')
                'CustomRep'     = $null
            } -MemberOf @{
                'svc_hidden' = @('CustomRep')
            }

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeFalse
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\| svc\\_hidden \|' -and
                $Result -match 'could not be resolved'
            }
        }

        It 'skips when a hidden-member custom DCSync group has memberOf on a non-SPN user' {
            $bob = Get-DcSyncUser -Name 'bob' -Rid '1131'
            $custom = Get-FixtureObject -Name 'CustomRep' -Rid '1211'
            $groups = @(Get-FixtureGroup) + $custom
            $ace = @(@{ Type = 0; Sid = "$script:domainSid-1211"; Flags = 0; Mask = 0x100 })
            Use-DcSyncAd -User @(Get-DcSyncUser), $bob -Group $groups -Ace $ace -Member @{
                'Domain Admins' = @('alice')
                'CustomRep'     = $null
            } -MemberOf @{
                'bob' = @('CustomRep')
            }

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'could not be resolved'
            }
        }

        It 'passes when a custom DCSync security group is genuinely empty' {
            $custom = Get-FixtureObject -Name 'EmptyRep' -Rid '1212'
            $groups = @(Get-FixtureGroup) + $custom
            $ace = @(@{ Type = 0; Sid = "$script:domainSid-1212"; Flags = 0; Mask = 0x100 })
            Use-DcSyncAd -User @(Get-DcSyncUser) -Group $groups -Ace $ace -Member @{
                'Domain Admins' = @('alice')
                'EmptyRep'      = @()
            }

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeTrue
        }

        It 'skips rather than failing on a conditional callback Allow ACE for an SPN user' {
            $svc = Get-DcSyncUser -Name 'svc_cond' -Rid '1132' -Spn 'http/cond.contoso.com'
            $ace = @(@{
                    Type = 9; Sid = "$script:domainSid-1132"; Flags = 0; Mask = 0x100; Extra = 4
                })
            Use-DcSyncAd -User @(Get-DcSyncUser), $svc -Ace $ace

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'could not be resolved' -and
                $SkippedCustomReason -match 'svc\\_cond'
            }
        }

        It 'fails on unconditional grant while surfacing conditional Allow ACE in gap note' {
            $svcReal = Get-DcSyncUser -Name 'svc_real' -Rid '1133' -Spn 'http/real.contoso.com'
            $svcCond = Get-DcSyncUser -Name 'svc_cond' -Rid '1134' -Spn 'http/cond.contoso.com'
            $ace = @(
                @{ Type = 0; Sid = "$script:domainSid-1133"; Flags = 0; Mask = 0x100 }
                @{ Type = 9; Sid = "$script:domainSid-1134"; Flags = 0; Mask = 0x100; Extra = 4 }
            )
            Use-DcSyncAd -User @(Get-DcSyncUser), $svcReal, $svcCond -Ace $ace

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeFalse
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\| svc\\_real \|' -and
                $Result -notmatch '\| svc\\_cond \|' -and
                $Result -match 'could not be resolved'
            }
        }

        It 'passes for a conditional Allow ACE on forest-root Enterprise Admins in child' {
            $ace = @(
                @{ Type = 0; Sid = 'S-1-5-32-544'; Flags = 0; Mask = 0x100 }
                @{ Type = 9; Sid = "$script:forestSid-519"; Flags = 0; Mask = 0x10000000
                    Extra = 4 }
            )
            Use-DcSyncAd -ChildDomain -Ace $ace

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeTrue
        }

        It 'passes for a conditional Allow ACE on an empty security group' {
            $custom = Get-FixtureObject -Name 'EmptyCond' -Rid '1213'
            $groups = @(Get-FixtureGroup) + $custom
            $ace = @(@{
                    Type = 9; Sid = "$script:domainSid-1213"; Flags = 0; Mask = 0x100; Extra = 4
                })
            Use-DcSyncAd -User @(Get-DcSyncUser) -Group $groups -Ace $ace -Member @{
                'Domain Admins' = @('alice')
                'EmptyCond'     = @()
            }

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeTrue
        }

        It 'passes for a conditional Allow ACE when earlier Deny blocks its rights' {
            $svc = Get-DcSyncUser -Name 'svc_cdeny' -Rid '1135' -Spn 'http/cdeny.contoso.com'
            $ace = @(
                @{ Type = 6; Sid = "$script:domainSid-1135"; Flags = 0; Mask = 0x100
                    ObjectType = $script:getChangesAll }
                @{ Type = 11; Sid = "$script:domainSid-1135"; Flags = 0; Mask = 0x100
                    ObjectType = $script:getChangesAll; Extra = 4 }
            )
            Use-DcSyncAd -User @(Get-DcSyncUser), $svc -Ace $ace

            Test-MtAnssiAdDcSyncServicePrincipalName | Should -BeTrue
        }
    }
}
