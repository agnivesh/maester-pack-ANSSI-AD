BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.056.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdPreWindows2000AdditionalMember {
        InModuleScope Maester { Test-MtAnssiAdPreWindows2000AdditionalMember }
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
            [switch] $Unlisted)
        [PSCustomObject]@{
            Dn = $Dn; Sid = $Sid; Unread = [bool]$Unread; Unlisted = [bool]$Unlisted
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

Describe 'Test-MtAnssiAdPreWindows2000AdditionalMember' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\reader' }
    }

    Context 'verdict' {
        It 'passes when the group only has Authenticated Users' {
            Use-Ad

            Test-MtAnssiAdPreWindows2000AdditionalMember | Should -Be $true
        }

        It 'passes when the group is empty and Users shows a member' {
            Use-Ad -Member @()
            Use-UsersGroup -Case 'readable'

            Test-MtAnssiAdPreWindows2000AdditionalMember | Should -Be $true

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

            Test-MtAnssiAdPreWindows2000AdditionalMember | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'as CONTOSO\\\\reader, found no member of' -and
                $SkippedCustomReason -match 'S-1-5-32-545'
            }
        }

        It 'does not read Users when the group shows a member' {
            Use-Ad
            Use-UsersGroup -Case 'failing'

            Test-MtAnssiAdPreWindows2000AdditionalMember | Should -Be $true

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly `
                -ParameterFilter { $Filter -like '*\21\02\00\00))' }
        }

        It 'fails for <Name> next to Authenticated Users' -ForEach @(
            @{ Name = 'Everyone'; Sid = 'S-1-1-0' }
            @{ Name = 'Anonymous Logon'; Sid = 'S-1-5-7' }
            @{ Name = 'an account of the domain'; Sid = 'S-1-5-21-1-2-3-1105' }
            @{ Name = 'a server of the certificate services'; Sid = 'S-1-5-21-1-2-3-1110' }
        ) {
            Use-Ad -Member @((Get-MemberFixture 'S-1-5-11'), (Get-MemberFixture $Sid))

            Test-MtAnssiAdPreWindows2000AdditionalMember | Should -Be $false
        }

        It 'fails for a member merely named like Authenticated Users' {
            Use-Ad -Member @(
                Get-MemberFixture 'S-1-5-21-1-2-3-1105' -Dn ($script:fsp -f 'S-1-5-11'))

            Test-MtAnssiAdPreWindows2000AdditionalMember | Should -Be $false
        }

        It 'fails for a member of another domain, which cannot be Authenticated Users' {
            Use-Ad -Member @((Get-MemberFixture 'S-1-5-11'),
                (Get-MemberFixture -Dn 'CN=Bob,CN=Users,DC=child,DC=contoso,DC=com' -Unread))

            Test-MtAnssiAdPreWindows2000AdditionalMember | Should -Be $false
        }
    }

    Context 'group that does not list every member' {
        It 'is skipped, naming the identity, when no additional member is found' {
            Use-Ad -Member @(Get-MemberFixture 'S-1-5-11' -Unlisted)

            Test-MtAnssiAdPreWindows2000AdditionalMember | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'found only by their memberOf attribute: 1\.' -and
                $SkippedCustomReason -match 'CONTOSO\\\\reader'
            }
        }

        It 'fails on an additional member and says the list is incomplete' {
            Use-Ad -Member @((Get-MemberFixture 'S-1-5-11'),
                (Get-MemberFixture 'S-1-1-0' -Unlisted))

            Test-MtAnssiAdPreWindows2000AdditionalMember | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'found only by their memberOf attribute: 1\.'
            }
        }
    }

    Context 'result text' {
        It 'says the group holds only the default member and names the identity that read it' {
            Use-Ad

            $null = Test-MtAnssiAdPreWindows2000AdditionalMember

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'no member besides Authenticated Users' -and
                $Result -match 'were read by the pack as CONTOSO\\\\reader'
            }
        }

        It 'lists each additional member with its SID and leaves Authenticated Users out' {
            Use-Ad -Member @((Get-MemberFixture 'S-1-5-11'), (Get-MemberFixture 'S-1-1-0'),
                (Get-MemberFixture -Dn 'CN=Bob,CN=Users,DC=child,DC=contoso,DC=com' -Unread))

            $null = Test-MtAnssiAdPreWindows2000AdditionalMember

            Should -Invoke @detail -ParameterFilter {
                $plain = $Result -replace '\\', ''
                $Result -match '2 members besides Authenticated Users' -and
                $plain -match '\| Everyone \| S-1-1-0 \|' -and
                $plain -match 'CN=Bob,CN=Users,DC=child' -and
                $plain -match 'Not read: a member of another domain' -and
                $plain -notmatch 'S-1-5-11'
            }
        }

        It 'gives the unread members when it fails anyway' {
            Use-Ad -Member @((Get-MemberFixture 'S-1-1-0'),
                (Get-MemberFixture -Dn 'CN=Hidden,OU=Staff,DC=contoso,DC=com' -Unread))

            Test-MtAnssiAdPreWindows2000AdditionalMember | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'could not be read were not assessed: 1 '
            }
        }
    }

    Context 'test cannot run' {
        It 'is skipped when a member of the domain has a SID that could not be read' {
            Use-Ad -Member @((Get-MemberFixture 'S-1-5-11'),
                (Get-MemberFixture -Dn 'CN=Hidden,OU=Staff,DC=contoso,DC=com' -Unread))

            Test-MtAnssiAdPreWindows2000AdditionalMember | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'could not be read were not assessed: 1 ' -and
                $SkippedCustomReason -match 'CONTOSO\\\\reader'
            }
        }

        It 'is skipped when no group has the SID S-1-5-32-554' {
            Use-Ad -NoGroup

            Test-MtAnssiAdPreWindows2000AdditionalMember | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'S-1-5-32-554'
            }
        }

        It 'is skipped with the error when the pack cannot read the members' {
            Use-Ad -Member @(Get-MemberFixture 'S-1-1-0')
            Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
                $Filter -like '(memberOf=*'
            } -MockWith { throw 'The LDAP server is unavailable.' }

            Test-MtAnssiAdPreWindows2000AdditionalMember | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'were not assessed' -and
                $SkippedCustomReason -match 'The LDAP server is unavailable'
            }
        }

        It 'is skipped when Maester is not connected' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { $null }

            Test-MtAnssiAdPreWindows2000AdditionalMember | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'ProtocolEvidence'
            }
        }
    }
}
