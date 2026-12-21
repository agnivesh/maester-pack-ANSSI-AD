BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPermissionFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.029.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdMicrosoftDnsPermission {
        InModuleScope Maester { Test-MtAnssiAdMicrosoftDnsPermission }
    }

    $script:dnsAdmins = "$script:domainSid-1101"

    # The container with its default entry for DnsAdmins, and the group with the members given.
    function Get-ChildGuid {
        param([string] $Class)
        InModuleScope Maester -Parameters @{ Class = $Class } {
            param($Class)
            Get-MtAnssiAdClassGuid -ObjectClass $Class
        }
    }

    function Use-Target {
        param([hashtable[]] $Ace = @(), [hashtable] $Privileged = @{}, [object[]] $DnsMember = @(),
            [hashtable] $MemberOf = @{}, [switch] $NoDefault)
        $set = $Privileged.Clone()
        $set.Group = @(Get-FixtureGroup) + @(Get-FixtureObject -Name 'DnsAdmins' -Rid '1101') +
        @(Get-FixtureObject -Name 'Domain Users' -Rid '513')
        $set.User = @((Get-FixtureObject -Name 'alice' -Rid '1100'),
            (Get-FixtureObject -Name 'bob' -Rid '1102'))
        $member = @{ 'Domain Admins' = @('alice') }
        foreach ($name in $set.Member.Keys) { $member[$name] = $set.Member[$name] }
        $member['DnsAdmins'] = $DnsMember
        $set.Member = $member
        $set.MemberOf = $MemberOf
        $default = @{ Type = 0; Flags = 0; Mask = 0xE00BF; Sid = $script:dnsAdmins }
        Use-PermissionAd -Privileged $set -Object @(
            Get-DirectoryObject -Dn "CN=MicrosoftDNS,CN=System,$script:root" -Class 'container' `
                -Ace (@(if (-not $NoDefault) { $default }) + $Ace))
    }
}

Describe 'Test-MtAnssiAdMicrosoftDnsPermission' {
    BeforeEach { Initialize-PrivilegedTest }

    It 'passes in a child domain, although the administrators of the root are not collected' {
        Use-ChildState
        Use-Target

        Test-MtAnssiAdMicrosoftDnsPermission | Should -Be $true

        Assert-Detail -Without 'may be incomplete'
    }

    It 'passes for the default right of DnsAdmins while the group has <Name>' -ForEach @(
        @{ Name = 'no member'; Member = @() }
        @{ Name = 'a privileged member only'; Member = @('alice') }
    ) {
        Use-Target -DnsMember $Member

        Test-MtAnssiAdMicrosoftDnsPermission | Should -Be $true

        Assert-Detail -Result 'DnsAdmins holds rights on the container by default' `
            -Severity 'Critical'
    }

    It 'fails for that right when DnsAdmins has a member that is not privileged' {
        Use-Target -DnsMember @('bob')

        Test-MtAnssiAdMicrosoftDnsPermission | Should -Be $false

        Assert-Detail -Result '\| DnsAdmins \| WriteDacl \| Critical \|'
    }

    It 'says that members may be missing only when DnsAdmins holds a right' {
        Use-Target -NoDefault -Privileged @{ PrimaryGroup = @{ bob = $null } }
        Test-MtAnssiAdMicrosoftDnsPermission | Should -Be $true
        Assert-Detail -Without 'members of DnsAdmins may be incomplete'
    }

    It 'doubts a right of <Name> while the SID of DnsAdmins is unknown: <Doubt>' -ForEach @(
        @{ Name = 'a SID that was not collected'; Sid = 'S-1-5-21-1-2-3-1101'; Doubt = $true }
        @{ Name = 'a collected account'; Sid = 'S-1-5-21-1-2-3-1102'; Doubt = $false }
        @{ Name = 'a well-known SID'; Sid = 'S-1-5-20'; Doubt = $false }
    ) {
        Use-Target -NoDefault -Ace (Get-StrangerAce -Sid $Sid)
        $script:fixtureState.Groups.Where({ $_.Name -eq 'DnsAdmins' })[0].Sid = $null

        Test-MtAnssiAdMicrosoftDnsPermission | Should -Be $(if ($Doubt) { $null } else { $false })

        if ($Doubt) { Assert-Detail -Skipped "\| $Sid \| GenericAll \|.*may be DnsAdmins" }
    }

    It 'knows the default right of DnsAdmins by the SID that only the pack could read' {
        Use-Target -DnsMember @('alice')
        $script:fixtureState.Groups.Where({ $_.Name -eq 'DnsAdmins' })[0].Sid = $null
        # S-1-5-21-1-2-3-1101
        $script:own[(Get-FixtureDn 'DnsAdmins')] = @{ objectSid = @(, [byte[]](1, 5, 0, 0, 0, 0, 0,
                    5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0x4d, 4, 0, 0)) }

        Test-MtAnssiAdMicrosoftDnsPermission | Should -Be $true
    }

    It 'doubts a right of an uncollected SID when DnsAdmins was not found' {
        Use-Target
        $script:fixtureState.Groups = @($script:fixtureState.Groups |
                Where-Object { $_.Name -ne 'DnsAdmins' })

        Test-MtAnssiAdMicrosoftDnsPermission | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'may be DnsAdmins'
    }

    It 'doubts such a right although DnsAdmins has an ordinary member' {
        Use-Target -DnsMember @('bob')
        $script:fixtureState.Groups.Where({ $_.Name -eq 'DnsAdmins' })[0].Sid = $null

        Test-MtAnssiAdMicrosoftDnsPermission | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'may be DnsAdmins'
    }

    It 'is skipped when members may be missing and <Name>' -ForEach @(
        @{ Name = 'DnsAdmins holds a right'; Set = @{}; Sid = $true }
        @{ Name = 'its SID is not known'; Set = @{ NoDefault = $true }; Sid = $false }
    ) {
        Use-Target @Set -Privileged @{ PrimaryGroup = @{ bob = $null } }
        if (-not $Sid) {
            $script:fixtureState.Groups.Where({ $_.Name -eq 'DnsAdmins' })[0].Sid = $null
        }

        Test-MtAnssiAdMicrosoftDnsPermission | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'members of DnsAdmins may be incomplete'
    }

    It 'fails for that right when <Member> is a member, even with an incomplete list' -ForEach @(
        @{ Member = 'CN=S-1-5-11,CN=ForeignSecurityPrincipals,DC=contoso,DC=com' }
        @{ Member = 'Domain Users' }
    ) {
        Use-ChildState
        Use-Target -DnsMember @($Member)

        Test-MtAnssiAdMicrosoftDnsPermission | Should -Be $false
    }

    It 'fails for a member of ordinary accounts although a privileged group was not returned' {
        Use-Target -DnsMember @('Domain Users')
        $script:fixtureState.Groups = @($script:fixtureState.Groups |
                Where-Object { $_.Name -ne 'Print Operators' })

        Test-MtAnssiAdMicrosoftDnsPermission | Should -Be $false
    }

    It 'is skipped when the only member hides its primary group' {
        Use-Target -DnsMember @('bob') -Privileged @{ PrimaryGroup = @{ bob = $null } }

        Test-MtAnssiAdMicrosoftDnsPermission | Should -BeNullOrEmpty

        Assert-Detail -Skipped '\| DnsAdmins \| WriteDacl \| Critical \| The members of DnsAdmins'
    }

    It 'does not pass when a member of DnsAdmins cannot be followed' {
        Use-Target -DnsMember @('CN=x,DC=other,DC=com')

        Test-MtAnssiAdMicrosoftDnsPermission | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'may be legitimate[\s\S]*\| DnsAdmins \| WriteDacl \|'
    }

    It 'sees a member that only its memberOf attribute shows' {
        Use-Target -MemberOf @{ 'bob' = @('DnsAdmins') }

        Test-MtAnssiAdMicrosoftDnsPermission | Should -Be $false
    }

    It 'reports creating zones as critical, since ANSSI gives this finding one level' {
        Use-Target -Ace (Get-StrangerAce -Mask 0x1)

        Test-MtAnssiAdMicrosoftDnsPermission | Should -Be $false

        Assert-Detail -Result '\| CreateChild \| Critical \|' -Severity 'Critical'
    }

    It 'passes for the right to create only <Class> objects' -ForEach @(
        foreach ($class in 'user', 'inetOrgPerson', 'computer', 'group', 'contact',
            'organizationalUnit') { @{ Class = $class } }
    ) {
        Use-Target -Ace (Get-StrangerAce -Mask 0x1 -ObjectType (Get-ChildGuid $Class))

        Test-MtAnssiAdMicrosoftDnsPermission | Should -Be $true
    }

    It 'fails for the right to create only <Class> objects' -ForEach @(
        @{ Class = 'dnsZone' }
        @{ Class = 'container' }
    ) {
        Use-Target -Ace (Get-StrangerAce -Mask 0x1 -ObjectType (Get-ChildGuid $Class))

        Test-MtAnssiAdMicrosoftDnsPermission | Should -Be $false

        Assert-Detail -Result '\| CreateChild \|'
    }

    It 'accepts the read access that ANSSI recommends for a delegation' {
        Use-Target -Ace (Get-StrangerAce -Mask 131220)

        Test-MtAnssiAdMicrosoftDnsPermission | Should -Be $true
    }

    It 'is skipped when the container is not found' {
        Use-PermissionAd

        Test-MtAnssiAdMicrosoftDnsPermission | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'Not found by the identity that read'
    }

    Context 'List Object mode' {
        It 'is skipped when dSHeuristics turns the mode on' {
            Use-Target
            $script:fixtureState.Configuration.DsHeuristics = '001'

            Test-MtAnssiAdMicrosoftDnsPermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'List Object mode is enabled'
            Should -Invoke Get-MtADDomainState -ModuleName Maester -ParameterFilter {
                $Categories -contains 'Configuration' }
        }

        It 'passes in that mode when DnsAdmins holds no right' {
            Use-Target -NoDefault
            $script:fixtureState.Configuration.DsHeuristics = '001'

            Test-MtAnssiAdMicrosoftDnsPermission | Should -Be $true
        }

        It 'passes without a List Object note when dSHeuristics returned no value' {
            Use-Target
            $script:fixtureState.Configuration.DsHeuristics = $null

            Test-MtAnssiAdMicrosoftDnsPermission | Should -Be $true

            Assert-Detail -Without 'List Object mode'
        }

        It 'fails for a right all the same' {
            Use-Target -Ace (Get-StrangerAce)
            $script:fixtureState.Configuration.DsHeuristics = '001'

            Test-MtAnssiAdMicrosoftDnsPermission | Should -Be $false

            Assert-Detail -Result 'List Object mode is enabled'
        }
    }

    Context 'data that could not be read' {
        It 'is skipped when the privileged accounts cannot be listed' {
            Use-PermissionAd -Privileged @{ User = @() }

            Test-MtAnssiAdMicrosoftDnsPermission | Should -BeNullOrEmpty
        }

        It 'is skipped with the error when the directory cannot be read' {
            Use-Target
            Mock Search-MtAnssiAdObjectSecurity -ModuleName Maester -MockWith { throw 'Down.' }

            Test-MtAnssiAdMicrosoftDnsPermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'Down\.'
        }

        It 'names a right that may be legitimate, and is skipped, with an incomplete list' {
            $privileged = @{ Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }
            Use-Target -Ace (
                Get-StrangerAce -Sid "$script:otherDomain-1105") -Privileged $privileged

            Test-MtAnssiAdMicrosoftDnsPermission | Should -BeNullOrEmpty

            Assert-Detail `
                -Skipped "may be legitimate[\s\S]*\| $script:otherDomain-1105 \| GenericAll \|"
        }

        It 'fails for <Name> even with an incomplete list' -ForEach @(
            @{ Name = 'everyone'; Sid = 'S-1-5-11' }
            @{ Name = 'an account of the domain'; Sid = 'S-1-5-21-1-2-3-1500' }
        ) {
            $privileged = @{ Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }
            Use-Target -Ace (Get-StrangerAce -Sid $Sid) -Privileged $privileged

            Test-MtAnssiAdMicrosoftDnsPermission | Should -Be $false
        }
    }
}
