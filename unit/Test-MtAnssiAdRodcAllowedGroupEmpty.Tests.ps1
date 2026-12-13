BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.067.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdRodcAllowedGroupEmpty {
        InModuleScope Maester { Test-MtAnssiAdRodcAllowedGroupEmpty }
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
    $script:groupDn = 'CN=Allowed RODC Password Replication Group,CN=Users,DC=contoso,DC=com'
    $script:domainSid = 'S-1-5-21-1-2-3'
    $script:fsp = 'CN={0},CN=ForeignSecurityPrincipals,DC=contoso,DC=com'

    # A member: its DN and the SID the memberOf search returns, or no SID when that search does
    # not return it.
    function Get-MemberFixture {
        param([string] $Sid, [string] $Dn = ($script:fsp -f $Sid), [switch] $Unread)
        [PSCustomObject]@{ Dn = $Dn; Sid = $Sid; Unread = [bool]$Unread }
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
        param(
            [object[]] $Member = @(Get-MemberFixture 'S-1-5-21-1-2-3-1105'),
            [switch] $NoGroup,
            [object] $DomainSid = [PSCustomObject]@{ Value = $script:domainSid },
            [switch] $HiddenMember
        )
        $state = [PSCustomObject]@{
            Domain           = [PSCustomObject]@{ DomainSID = $DomainSid }
            ProtocolEvidence = $script:evidence
        }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

        $group = @([PSCustomObject]@{
                DistinguishedName = $script:groupDn
                Attribute         = @{ member = @($Member | ForEach-Object Dn) }
            })
        if ($HiddenMember) { $group[0].Attribute = @{} }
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
        param(
            [ValidateSet('readable', 'empty', 'hidden', 'not found', 'failing')]
            [string] $Case = 'readable'
        )
        $member = $script:fsp -f 'S-1-5-11'
        $attribute = if ($Case -eq 'readable') { @{ member = @($member) } } else { @{} }
        $group = @([PSCustomObject]@{
                DistinguishedName = 'CN=Users,CN=Builtin,DC=contoso,DC=com'; Attribute = $attribute
            })
        if ($Case -eq 'not found') { $group = @() }
        $answer = { $group }.GetNewClosure()
        if ($Case -eq 'failing') { $answer = { throw 'Users cannot be read.' } }
        $found = @()
        if ($Case -in 'readable', 'hidden') {
            $found = @([PSCustomObject]@{
                    DistinguishedName = $member
                    Attribute         = @{ objectSid = @(, (Get-SidByte 'S-1-5-11')) }
                })
        }
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter -like '*\21\02\00\00))'
        } -MockWith $answer
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter -like '(memberOf=CN=Users,CN=Builtin,*'
        } -MockWith ({ $found }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdRodcAllowedGroupEmpty' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\reader' }
    }

    Context 'verdict' {
        It 'passes with the limit of the check when the group is empty and Users lists a member' {
            Use-Ad -Member @()
            Use-UsersGroup

            Test-MtAnssiAdRodcAllowedGroupEmpty | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'accepted as empty because the built-in Users group' -and
                $Result -match 'restriction on this group alone would not be noticed'
            }
        }

        It 'is skipped when the group is empty and Users, read to verify it, is <Case>' -ForEach @(
            @{ Case = 'empty'; Why = 'shows none either' }
            @{ Case = 'hidden'; Why = 'member attribute of that group is hidden' }
            @{ Case = 'not found'; Why = 'was not found' }
            @{ Case = 'failing'; Why = 'Users cannot be read' }
        ) {
            Use-Ad -Member @()
            Use-UsersGroup -Case $Case

            Test-MtAnssiAdRodcAllowedGroupEmpty | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'as CONTOSO\\\\reader, found no member of' -and
                $SkippedCustomReason -match 'S-1-5-32-545' -and $SkippedCustomReason -match $Why
            }
        }

        It 'does not read Users when the group shows a member' {
            Use-Ad
            Use-UsersGroup -Case 'failing'

            Test-MtAnssiAdRodcAllowedGroupEmpty | Should -Be $false

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly `
                -ParameterFilter { $Filter -like '*\21\02\00\00))' }
        }

        It 'fails when the group has a member' {
            Use-Ad

            Test-MtAnssiAdRodcAllowedGroupEmpty | Should -Be $false
        }

        It 'fails when the group hides its member attribute but the member is found by memberOf' {
            Use-Ad -HiddenMember

            Test-MtAnssiAdRodcAllowedGroupEmpty | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'found only by their memberOf attribute: 1\.'
            }
        }

        It 'fails for a member whose SID could not be read' {
            Use-Ad -Member @(Get-MemberFixture -Dn 'CN=Hidden,OU=Staff,DC=contoso,DC=com' -Unread)

            Test-MtAnssiAdRodcAllowedGroupEmpty | Should -Be $false
        }

        It 'fails for a member of another domain' {
            Use-Ad -Member @(
                Get-MemberFixture -Dn 'CN=Bob,CN=Users,DC=child,DC=contoso,DC=com' -Unread)

            Test-MtAnssiAdRodcAllowedGroupEmpty | Should -Be $false
        }

        It 'searches the group by the domain SID followed by 571' {
            Use-Ad -Member @()

            $null = Test-MtAnssiAdRodcAllowedGroupEmpty

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $Filter -eq ('(&(objectClass=group)(objectSid=\01\05\00\00\00\00\00\05\15\00' +
                    '\00\00\01\00\00\00\02\00\00\00\03\00\00\00\3b\02\00\00))')
            }
        }

        It 'reads the SID of the domain from the bytes Maester keeps when it cannot decode them' {
            Use-Ad -Member @() -DomainSid (Get-SidByte $script:domainSid)
            Use-UsersGroup

            Test-MtAnssiAdRodcAllowedGroupEmpty | Should -Be $true
        }
    }

    Context 'result text' {
        It 'says the group is empty and names the identity that read it' {
            Use-Ad -Member @()
            Use-UsersGroup

            $null = Test-MtAnssiAdRodcAllowedGroupEmpty

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'is empty' -and
                $Result -match 'were read by the pack as CONTOSO\\\\reader'
            }
        }

        It 'lists every member with its SID, or says the SID was not read' {
            Use-Ad -Member @(
                (Get-MemberFixture 'S-1-5-21-1-2-3-1105' -Dn 'CN=Ann,DC=contoso,DC=com'),
                (Get-MemberFixture -Dn 'CN=Bob,CN=Users,DC=child,DC=contoso,DC=com' -Unread))

            $null = Test-MtAnssiAdRodcAllowedGroupEmpty

            Should -Invoke @detail -ParameterFilter {
                $plain = $Result -replace '\\', ''
                $Result -match 'has 2 members' -and
                $plain -match '\| CN=Ann,DC=contoso,DC=com \| S-1-5-21-1-2-3-1105 \|' -and
                $plain -match '\| CN=Bob,CN=Users,DC=child,DC=contoso,DC=com \| Not read \|'
            }
        }
    }

    Context 'test cannot run' {
        It 'is skipped when the domain was not read' {
            Use-Ad
            $state = [PSCustomObject]@{ Domain = $null; ProtocolEvidence = $script:evidence }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdRodcAllowedGroupEmpty | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'Domain'
            }
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly
        }

        It 'is skipped when the SID of the domain is <Name>' -ForEach @(
            @{ Name = 'missing'; Sid = $null }
            @{ Name = 'not a domain SID'; Sid = 'S-1-5-32' }
        ) {
            Use-Ad -DomainSid $Sid

            Test-MtAnssiAdRodcAllowedGroupEmpty | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'SID of the domain'
            }
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly
        }

        It 'is skipped when no group has the SID' {
            Use-Ad -NoGroup

            Test-MtAnssiAdRodcAllowedGroupEmpty | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'RID 571' -and
                $SkippedCustomReason -match 'CONTOSO\\\\reader'
            }
        }

        It 'is skipped with the error when the pack cannot read the group' {
            Use-Ad
            Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
                $Filter -like '(&(objectClass=group)*'
            } -MockWith { throw 'The LDAP server is unavailable.' }

            Test-MtAnssiAdRodcAllowedGroupEmpty | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'were not assessed' -and
                $SkippedCustomReason -match 'The LDAP server is unavailable'
            }
        }

        It 'is skipped when Maester is not connected' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { $null }

            Test-MtAnssiAdRodcAllowedGroupEmpty | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter { $SkippedBecause -eq 'Custom' }
        }
    }
}
