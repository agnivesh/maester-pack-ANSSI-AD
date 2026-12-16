BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.039.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdPreWindows2000AnonymousAccess {
        InModuleScope Maester { Test-MtAnssiAdPreWindows2000AnonymousAccess }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }
    $script:evidence = [PSCustomObject]@{
        ResolvedServer       = 'dc1.contoso.com'
        TlsMode              = 'Ldaps'
        DefaultNamingContext = 'DC=contoso,DC=com'
    }
    $script:groupDn = 'CN=Pre-Windows 2000 Compatible Access,CN=Builtin,DC=contoso,DC=com'
    $script:fsp = 'CN={0},CN=ForeignSecurityPrincipals,DC=contoso,DC=com'

    # A member: its DN and the SID the memberOf search returns, or no SID when that search does
    # not return it. An unlisted one is missing from the member attribute of the group.
    function Get-MemberFixture {
        param([string] $Sid, [string] $Dn = ($script:fsp -f $Sid), [switch] $Unread,
            [switch] $Unlisted, [string[]] $ObjectClass, [string] $GroupType)
        [PSCustomObject]@{
            Dn = $Dn; Sid = $Sid; Unread = [bool]$Unread; Unlisted = [bool]$Unlisted
            ObjectClass = $ObjectClass; GroupType = $GroupType
        }
    }

    function Get-SidByte {
        param([string] $Sid)
        $hex = InModuleScope Maester -Parameters @{ Sid = $Sid } {
            param($Sid)
            ConvertTo-MtAnssiAdSidFilter -Sid $Sid
        }
        , [byte[]]@(($hex -split '\\' | Where-Object { $_ }) |
                ForEach-Object { [Convert]::ToByte($_, 16) })
    }

    # The directory as the pack's searches see it: the group found by its SID, then its members.
    function Use-Ad {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', 'NoGroup',
            Justification = 'The mock uses it through GetNewClosure; the analyzer misses that.')]
        param([object[]] $Member = @(Get-MemberFixture 'S-1-5-11'), [switch] $NoGroup)
        $state = [PSCustomObject]@{ Domain = @{}; ProtocolEvidence = $script:evidence }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

        $group = @([PSCustomObject]@{
                DistinguishedName = $script:groupDn
                Attribute         = @{ member = @($Member |
                            Where-Object { -not $_.Unlisted } | ForEach-Object Dn) }
            })
        if ($NoGroup) { $group = @() }
        $rows = @(foreach ($item in $Member | Where-Object { -not $_.Unread }) {
                [PSCustomObject]@{
                    DistinguishedName = $item.Dn
                    Attribute         = @{ objectSid = @(, (Get-SidByte $item.Sid)) }
                }
            })
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter -like '(&(objectClass=group)*'
        } -MockWith ({ $group }.GetNewClosure())
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter -like '(memberOf=*'
        } -MockWith ({ $rows }.GetNewClosure())
    }

    function Use-NestedAd {
        param([hashtable] $GroupMap)
        $state = [PSCustomObject]@{ Domain = @{}; ProtocolEvidence = $script:evidence }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
        $byFilter = @{}
        $byMemberOf = @{}
        $byThrow = @{}
        foreach ($sid in $GroupMap.Keys) {
            $entry = $GroupMap[$sid]
            $hex = InModuleScope Maester -Parameters @{ Sid = $sid } {
                param($Sid)
                ConvertTo-MtAnssiAdSidFilter -Sid $Sid
            }
            $filterKey = "(&(objectClass=group)(objectSid=$hex))"
            if ($entry.Throw) {
                $byThrow[$filterKey] = $entry.Throw
                continue
            }
            $groupAttr = @{
                member = @($entry.Member | Where-Object { -not $_.Unlisted } | ForEach-Object Dn)
            }
            if ($entry.GroupType) { $groupAttr['groupType'] = @([string]$entry.GroupType) }
            $byFilter[$filterKey] = @([PSCustomObject]@{
                    DistinguishedName = $entry.Dn
                    Attribute         = $groupAttr
                })
            $escDn = InModuleScope Maester -Parameters @{ Dn = $entry.Dn } {
                param($Dn)
                ConvertTo-MtAnssiAdLdapFilterValue -Value $Dn
            }
            $byMemberOf["(memberOf=$escDn)"] = @(
                foreach ($m in $entry.Member | Where-Object { -not $_.Unread }) {
                    $mAttr = @{ objectSid = @(, (Get-SidByte $m.Sid)) }
                    if ($m.ObjectClass) { $mAttr['objectClass'] = $m.ObjectClass }
                    if ($m.GroupType) { $mAttr['groupType'] = @($m.GroupType) }
                    [PSCustomObject]@{
                        DistinguishedName = $m.Dn
                        Attribute         = $mAttr
                    }
                })
        }
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter -like '(&(objectClass=group)*'
        } -MockWith ({
                param($Filter)
                if ($byThrow.ContainsKey($Filter)) { throw $byThrow[$Filter] }
                if ($byFilter.ContainsKey($Filter)) { $byFilter[$Filter] } else { @() }
            }.GetNewClosure())
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter -like '(memberOf=*'
        } -MockWith ({
                param($Filter)
                if ($byMemberOf.ContainsKey($Filter)) { $byMemberOf[$Filter] } else { @() }
            }.GetNewClosure())
    }

    # The built-in Users group, read only when the group of the test shows no member.
    function Use-UsersGroup {
        param([ValidateSet('readable', 'empty', 'not found', 'failing')] [string] $Case)
        $dn = 'CN=Users,CN=Builtin,DC=contoso,DC=com'
        $member = 'CN=S-1-5-11,CN=ForeignSecurityPrincipals,DC=contoso,DC=com'
        $attribute = if ($Case -eq 'readable') { @{ member = @($member) } } else { @{} }
        $group = @([PSCustomObject]@{ DistinguishedName = $dn; Attribute = $attribute })
        if ($Case -eq 'not found') { $group = @() }
        $answer = { $group }.GetNewClosure()
        if ($Case -eq 'failing') { $answer = { throw 'Users cannot be read.' } }
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter -like '*\21\02\00\00))'
        } -MockWith $answer
    }
}

Describe 'Test-MtAnssiAdPreWindows2000AnonymousAccess' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\reader' }
    }

    Context 'verdict' {
        It 'fails when Anonymous Logon is a member' {
            Use-Ad -Member @((Get-MemberFixture 'S-1-5-11'), (Get-MemberFixture 'S-1-5-7'))

            Test-MtAnssiAdPreWindows2000AnonymousAccess | Should -Be $false
        }

        It 'fails when Anonymous Logon is the only member' {
            Use-Ad -Member @(Get-MemberFixture 'S-1-5-7')

            Test-MtAnssiAdPreWindows2000AnonymousAccess | Should -Be $false
        }

        It 'fails on the SID, whatever the name of the member' {
            Use-Ad -Member @(
                Get-MemberFixture 'S-1-5-7' -Dn 'CN=Anonymous,CN=Users,DC=contoso,DC=com')

            Test-MtAnssiAdPreWindows2000AnonymousAccess | Should -Be $false
        }

        It 'passes when the group only has Authenticated Users' {
            Use-Ad

            Test-MtAnssiAdPreWindows2000AnonymousAccess | Should -Be $true
        }

        It 'passes when the group is empty and Users shows a member' {
            Use-Ad -Member @()
            Use-UsersGroup -Case 'readable'

            Test-MtAnssiAdPreWindows2000AnonymousAccess | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'accepted as empty because the built-in Users group' -and
                $Result -match 'restriction on this group alone would not be noticed'
            }
        }

        It 'is skipped when the group is empty and Users, read to verify it, is <Case>' -ForEach @(
            @{ Case = 'empty' }, @{ Case = 'not found' }, @{ Case = 'failing' }
        ) {
            Use-Ad -Member @()
            Use-UsersGroup -Case $Case

            Test-MtAnssiAdPreWindows2000AnonymousAccess | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'as CONTOSO\\\\reader, found no member of' -and
                $SkippedCustomReason -match 'S-1-5-32-545'
            }
        }

        It 'does not read Users when the group shows a member' {
            Use-Ad
            Use-UsersGroup -Case 'failing'

            Test-MtAnssiAdPreWindows2000AnonymousAccess | Should -Be $true

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly `
                -ParameterFilter { $Filter -like '*\21\02\00\00))' }
        }

        It 'passes with Everyone as a member, which ANSSI-AD-056 reports' {
            Use-Ad -Member @(Get-MemberFixture 'S-1-1-0')

            Test-MtAnssiAdPreWindows2000AnonymousAccess | Should -Be $true
        }

        It 'passes for a member merely named like the SID of Anonymous Logon' {
            Use-Ad -Member @(Get-MemberFixture 'S-1-5-21-1-2-3-1105' -Dn ($script:fsp -f 'S-1-5-7'))

            Test-MtAnssiAdPreWindows2000AnonymousAccess | Should -Be $true
        }

        It 'does not take a SID that starts like Anonymous Logon for it' {
            Use-Ad -Member @(Get-MemberFixture 'S-1-5-70')

            Test-MtAnssiAdPreWindows2000AnonymousAccess | Should -Be $true
        }

        It 'passes when an unread member belongs to another domain' {
            Use-Ad -Member @((Get-MemberFixture 'S-1-5-11'),
                (Get-MemberFixture -Dn 'CN=Bob,CN=Users,DC=child,DC=contoso,DC=com' -Unread))

            Test-MtAnssiAdPreWindows2000AnonymousAccess | Should -Be $true
        }

        It 'searches the group by the SID S-1-5-32-554' {
            Use-Ad

            $null = Test-MtAnssiAdPreWindows2000AnonymousAccess

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $Filter -eq ('(&(objectClass=group)(objectSid=\01\02\00\00\00\00\00\05\20\00' +
                    '\00\00\2a\02\00\00))')
            }
        }

        It 'fails when Anonymous Logon is nested via a custom group' {
            $customSid = 'S-1-5-21-1-2-3-1001'
            $customDn = 'CN=NestedGroup,OU=Groups,DC=contoso,DC=com'
            Use-NestedAd -GroupMap @{
                'S-1-5-32-554' = @{
                    Dn     = $script:groupDn
                    Member = @(Get-MemberFixture $customSid -Dn $customDn `
                            -ObjectClass @('top', 'group') -GroupType '2147483648')
                }
                $customSid     = @{
                    Dn        = $customDn
                    GroupType = '2147483648'
                    Member    = @(Get-MemberFixture 'S-1-5-7')
                }
            }

            Test-MtAnssiAdPreWindows2000AnonymousAccess | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                ($Result -replace '\\', '') -match 'NestedGroup'
            }
        }

        It 'fails on direct Anonymous Logon even if nested group lookup throws' {
            $customSid = 'S-1-5-21-1-2-3-1001'
            $customDn = 'CN=NestedGroup,OU=Groups,DC=contoso,DC=com'
            Use-NestedAd -GroupMap @{
                'S-1-5-32-554' = @{
                    Dn     = $script:groupDn
                    Member = @(
                        (Get-MemberFixture 'S-1-5-7'),
                        (Get-MemberFixture $customSid -Dn $customDn)
                    )
                }
                $customSid     = @{ Throw = 'Nested lookup failed.' }
            }

            Test-MtAnssiAdPreWindows2000AnonymousAccess | Should -Be $false
        }

        It 'is skipped cleanly when nested group lookup throws and no direct match exists' {
            $customSid = 'S-1-5-21-1-2-3-1001'
            $customDn = 'CN=NestedGroup,OU=Groups,DC=contoso,DC=com'
            Use-NestedAd -GroupMap @{
                'S-1-5-32-554' = @{
                    Dn     = $script:groupDn
                    Member = @(Get-MemberFixture $customSid -Dn $customDn)
                }
                $customSid     = @{ Throw = 'Nested lookup failed.' }
            }

            Test-MtAnssiAdPreWindows2000AnonymousAccess | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'Nested lookup failed'
            }
        }

        It 'fails when Anonymous Logon is nested via one group even if another nested lookup throws' {
            $sidA = 'S-1-5-21-1-2-3-1001'
            $dnA = 'CN=GroupA,OU=Groups,DC=contoso,DC=com'
            $sidB = 'S-1-5-21-1-2-3-1002'
            $dnB = 'CN=GroupB,OU=Groups,DC=contoso,DC=com'
            Use-NestedAd -GroupMap @{
                'S-1-5-32-554' = @{
                    Dn     = $script:groupDn
                    Member = @(
                        (Get-MemberFixture $sidA -Dn $dnA),
                        (Get-MemberFixture $sidB -Dn $dnB)
                    )
                }
                $sidA          = @{
                    Dn        = $dnA
                    GroupType = '2147483648'
                    Member    = @(Get-MemberFixture 'S-1-5-7')
                }
                $sidB          = @{ Throw = 'Nested lookup failed.' }
            }

            Test-MtAnssiAdPreWindows2000AnonymousAccess | Should -Be $false
        }

        It 'is skipped when a nested security group shows no member' {
            $customSid = 'S-1-5-21-1-2-3-1001'
            $customDn = 'CN=NestedGroup,OU=Groups,DC=contoso,DC=com'
            Use-NestedAd -GroupMap @{
                'S-1-5-32-554' = @{
                    Dn     = $script:groupDn
                    Member = @(Get-MemberFixture $customSid -Dn $customDn `
                            -ObjectClass @('top', 'group') -GroupType '2147483648')
                }
                $customSid     = @{
                    Dn        = $customDn
                    GroupType = '2147483648'
                    Member    = @()
                }
            }

            Test-MtAnssiAdPreWindows2000AnonymousAccess | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter { $SkippedBecause -eq 'Custom' }
        }

        It 'is skipped, not failed, when a nested group with Anonymous Logon has no readable groupType' {
            $customSid = 'S-1-5-21-1-2-3-1009'
            $customDn = 'CN=UnknownTypeGroup,OU=Groups,DC=contoso,DC=com'
            Use-NestedAd -GroupMap @{
                'S-1-5-32-554' = @{
                    Dn     = $script:groupDn
                    Member = @(Get-MemberFixture $customSid -Dn $customDn `
                            -ObjectClass @('top', 'group'))
                }
                $customSid     = @{
                    Dn     = $customDn
                    Member = @(Get-MemberFixture 'S-1-5-7')
                }
            }

            Test-MtAnssiAdPreWindows2000AnonymousAccess | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter { $SkippedBecause -eq 'Custom' }
        }

        It 'is skipped when a nested group has hidden members' {
            $customSid = 'S-1-5-21-1-2-3-1001'
            $customDn = 'CN=NestedGroup,OU=Groups,DC=contoso,DC=com'
            Use-NestedAd -GroupMap @{
                'S-1-5-32-554' = @{
                    Dn     = $script:groupDn
                    Member = @(Get-MemberFixture $customSid -Dn $customDn `
                            -ObjectClass @('top', 'group') -GroupType '2147483648')
                }
                $customSid     = @{
                    Dn        = $customDn
                    GroupType = '2147483648'
                    Member    = @(Get-MemberFixture 'S-1-5-11' -Unlisted)
                }
            }

            Test-MtAnssiAdPreWindows2000AnonymousAccess | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter { $SkippedBecause -eq 'Custom' }
        }

        It 'is skipped when a nested group has a member without a SID' {
            $customSid = 'S-1-5-21-1-2-3-1001'
            $customDn = 'CN=NestedGroup,OU=Groups,DC=contoso,DC=com'
            Use-NestedAd -GroupMap @{
                'S-1-5-32-554' = @{
                    Dn     = $script:groupDn
                    Member = @(Get-MemberFixture $customSid -Dn $customDn `
                            -ObjectClass @('top', 'group') -GroupType '2147483648')
                }
                $customSid     = @{
                    Dn        = $customDn
                    GroupType = '2147483648'
                    Member    = @(
                        Get-MemberFixture -Dn 'CN=Hidden,OU=Staff,DC=contoso,DC=com' -Unread)
                }
            }

            Test-MtAnssiAdPreWindows2000AnonymousAccess | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter { $SkippedBecause -eq 'Custom' }
        }

        It 'does not traverse a distribution group without the 0x80000000 security flag' {
            $distSid = 'S-1-5-21-1-2-3-1009'
            $distDn = 'CN=DistGroup,OU=Groups,DC=contoso,DC=com'
            Use-NestedAd -GroupMap @{
                'S-1-5-32-554' = @{
                    Dn     = $script:groupDn
                    Member = @(Get-MemberFixture $distSid -Dn $distDn `
                            -ObjectClass @('top', 'group') -GroupType '2')
                }
                $distSid       = @{
                    Dn        = $distDn
                    GroupType = '2'
                    Member    = @(Get-MemberFixture 'S-1-5-7')
                }
            }

            Test-MtAnssiAdPreWindows2000AnonymousAccess | Should -Be $true
        }

        It 'does not query known leaf user or computer members as groups' {
            $userSid = 'S-1-5-21-1-2-3-1105'
            $userDn = 'CN=Alice,OU=Staff,DC=contoso,DC=com'
            Use-NestedAd -GroupMap @{
                'S-1-5-32-554' = @{
                    Dn     = $script:groupDn
                    Member = @(Get-MemberFixture $userSid -Dn $userDn `
                            -ObjectClass @('top', 'person', 'organizationalPerson', 'user'))
                }
            }

            Test-MtAnssiAdPreWindows2000AnonymousAccess | Should -Be $true

            $userHex = InModuleScope Maester -Parameters @{ Sid = $userSid } {
                param($Sid)
                ConvertTo-MtAnssiAdSidFilter -Sid $Sid
            }
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly `
                -ParameterFilter { $Filter -eq "(&(objectClass=group)(objectSid=$userHex))" }
        }

        It 'terminates cleanly on a group membership cycle without Anonymous Logon' {
            $sidA = 'S-1-5-21-1-2-3-1001'
            $dnA = 'CN=GroupA,OU=Groups,DC=contoso,DC=com'
            $sidB = 'S-1-5-21-1-2-3-1002'
            $dnB = 'CN=GroupB,OU=Groups,DC=contoso,DC=com'
            Use-NestedAd -GroupMap @{
                'S-1-5-32-554' = @{
                    Dn     = $script:groupDn
                    Member = @(Get-MemberFixture $sidA -Dn $dnA `
                            -ObjectClass @('top', 'group') -GroupType '2147483648')
                }
                $sidA          = @{
                    Dn        = $dnA
                    GroupType = '2147483648'
                    Member    = @(Get-MemberFixture $sidB -Dn $dnB `
                            -ObjectClass @('top', 'group') -GroupType '2147483648')
                }
                $sidB          = @{
                    Dn        = $dnB
                    GroupType = '2147483648'
                    Member    = @(
                        (Get-MemberFixture $sidA -Dn $dnA),
                        (Get-MemberFixture 'S-1-5-32-554' -Dn $script:groupDn),
                        (Get-MemberFixture 'S-1-5-11')
                    )
                }
            }

            Test-MtAnssiAdPreWindows2000AnonymousAccess | Should -Be $true
        }
    }

    Context 'result text' {
        It 'says the group is clean and names the identity that read it' {
            Use-Ad

            $null = Test-MtAnssiAdPreWindows2000AnonymousAccess

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'does not include Anonymous Logon' -and
                $Result -match 'were read by the pack as CONTOSO\\\\reader' -and
                $Result -match 'dc1\.contoso\.com over Ldaps'
            }
        }

        It 'lists the Anonymous Logon member and none of the others' {
            Use-Ad -Member @((Get-MemberFixture 'S-1-5-11'), (Get-MemberFixture 'S-1-5-7'))

            $null = Test-MtAnssiAdPreWindows2000AnonymousAccess

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'includes Anonymous Logon' -and
                ($Result -replace '\\', '') -match 'CN=S-1-5-7,CN=ForeignSecurityPrincipals' -and
                $Result -notmatch 'S-1-5-11' -and $Result -match 'CONTOSO'
            }
        }

        It 'gives the unread members when it fails anyway' {
            Use-Ad -Member @((Get-MemberFixture 'S-1-5-7'),
                (Get-MemberFixture -Dn 'CN=Hidden,OU=Staff,DC=contoso,DC=com' -Unread))

            Test-MtAnssiAdPreWindows2000AnonymousAccess | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'includes Anonymous Logon' -and
                $Result -match 'could not be read were not assessed: 1 '
            }
        }

        It 'says the pack cannot use the credential Maester was given' {
            Use-Ad
            Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = '<redacted>' } }

            $null = Test-MtAnssiAdPreWindows2000AnonymousAccess

            Should -Invoke @detail -ParameterFilter { $Result -match 'cannot use it' }
        }
    }

    Context 'test cannot run' {
        It 'is skipped when a member of the domain has a SID that could not be read' {
            Use-Ad -Member @((Get-MemberFixture 'S-1-5-11'),
                (Get-MemberFixture -Dn 'CN=Hidden,OU=Staff,DC=contoso,DC=com' -Unread))

            Test-MtAnssiAdPreWindows2000AnonymousAccess | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'could not be read were not assessed: 1 ' -and
                $SkippedCustomReason -match 'CONTOSO\\\\reader'
            }
        }

        It 'is skipped, naming the identity, when the group does not list every member' {
            Use-Ad -Member @((Get-MemberFixture 'S-1-5-11'),
                (Get-MemberFixture 'S-1-1-0' -Unlisted))

            Test-MtAnssiAdPreWindows2000AnonymousAccess | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'found only by their memberOf attribute: 1\.' -and
                $SkippedCustomReason -match 'CONTOSO\\\\reader'
            }
        }

        It 'fails on an unlisted Anonymous Logon and says the list is incomplete' {
            Use-Ad -Member @(Get-MemberFixture 'S-1-5-7' -Unlisted)

            Test-MtAnssiAdPreWindows2000AnonymousAccess | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'found only by their memberOf attribute: 1\.'
            }
        }

        It 'is skipped when no group has the SID S-1-5-32-554' {
            Use-Ad -NoGroup

            Test-MtAnssiAdPreWindows2000AnonymousAccess | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'S-1-5-32-554' -and
                $SkippedCustomReason -match 'CONTOSO\\\\reader'
            }
        }

        It 'is skipped with the error when the pack cannot read the group' {
            Use-Ad
            Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
                $Filter -like '(&(objectClass=group)*'
            } -MockWith { throw 'The LDAP server is unavailable.' }

            Test-MtAnssiAdPreWindows2000AnonymousAccess | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'were not assessed' -and
                $SkippedCustomReason -match 'The LDAP server is unavailable' -and
                $SkippedCustomReason -match 'CONTOSO\\\\reader'
            }
        }

        It 'is skipped when Maester returned no connection details' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith {
                [PSCustomObject]@{ Domain = $null; ProtocolEvidence = $null }
            }
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { }

            Test-MtAnssiAdPreWindows2000AnonymousAccess | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'ProtocolEvidence'
            }
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly
        }

        It 'is skipped when Maester is not connected' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { $null }

            Test-MtAnssiAdPreWindows2000AnonymousAccess | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter { $SkippedBecause -eq 'Custom' }
        }
    }
}
