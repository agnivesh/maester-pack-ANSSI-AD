BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPermissionFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.049.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdPrivilegedContainerPermission {
        InModuleScope Maester { Test-MtAnssiAdPrivilegedContainerPermission }
    }

    $script:dc = Get-FixtureController -Name 'DC1' -Rid '1001'
    $script:rodc = Get-FixtureController -Name 'RODC1' -Rid '1002' -ReadOnly

    $script:gpLink = 'f30e3bbe-9ff0-11d1-b603-0000f80367c1'
    $script:site = "CN=Paris,CN=Sites,$script:configuration"
    $script:admin = "CN=alice,OU=Tier0,OU=Admin,$script:root"

    function Use-Target {
        param([hashtable[]] $Ace = @(), [hashtable] $Privileged = @{},
            [string] $On = "OU=Tier0,OU=Admin,$script:root", [hashtable] $Set = @{},
            [hashtable] $State = @{})
        $given = $Privileged.Clone()
        $given.User = @(
            Get-FixtureObject -Name 'alice' -Rid '1100' -Extra @{
                DistinguishedName = $script:admin }
            Get-FixtureObject -Name 'Administrator' -Rid '500')
        $given.Computer = @($script:dc.Computer)
        $member = @($script:admin, 'Administrator')
        if ($Privileged.Member) { $member += 'CN=x,DC=other,DC=com' }
        $given.Member = @{ 'Domain Admins' = $member }
        $child = (Get-FixtureController -Name 'DC9' -Rid '1009' -Site 'Rome').Entry
        $child.ServerReference = "CN=DC9,OU=Domain Controllers,DC=child,$script:root"
        $more = @{ DomainControllers = @($script:dc.Entry, $child) }
        foreach ($key in $State.Keys) { $more[$key] = $State[$key] }
        $class = [ordered]@{
            "OU=Admin,$script:root" = 'organizationalUnit'
            "OU=Tier0,OU=Admin,$script:root" = 'organizationalUnit'
            "OU=Domain Controllers,$script:root" = 'organizationalUnit'
            "OU=Other,$script:root" = 'organizationalUnit'
            "CN=Users,$script:root" = 'container'
            $script:site = 'site'; "CN=Rome,CN=Sites,$script:configuration" = 'site'
        }
        Use-PermissionAd -Privileged $given -State $more -Object @(
            foreach ($dn in $class.Keys) {
                $extra = @(if ($dn -eq $On -or $dn -match 'Other|Rome|Users') { $Ace })
                $item = @{ Dn = $dn; Class = $class[$dn]; Default = $class[$dn]; Ace = $extra }
                if ($dn -eq $On) { foreach ($key in $Set.Keys) { $item[$key] = $Set[$key] } }
                Get-DirectoryObject @item
            })
    }
}

Describe 'Test-MtAnssiAdPrivilegedContainerPermission' {
    BeforeEach { Initialize-PrivilegedTest }

    It 'passes in a child domain, and says that the administrators of the root are left out' {
        Use-ChildState
        Use-Target

        Test-MtAnssiAdPrivilegedContainerPermission | Should -Be $true

        Assert-Detail -Result 'Enterprise Admins of the forest root domain.*not checked here' `
            -Without 'may be'
    }

    It 'does not pass in a child domain when the SID of that group is not known' {
        $script:outsideSid = @{}
        Use-ChildState
        Use-Target

        Test-MtAnssiAdPrivilegedContainerPermission | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'list of privileged accounts may be incomplete' `
            -Without 'may be legitimate'
    }

    It 'in a child domain, <Name>' -ForEach @(
        @{ Name = 'accepts a right of a group that the root makes privileged'; Want = $true
            MemberOf = @{ stranger = @('CN=Enterprise Admins,CN=Users,DC=root,DC=com') }
            Like = 'Enterprise Admins of the forest root domain.*not checked' }
        @{ Name = 'reports it with the limit when nothing shows that membership'; Want = $false
            MemberOf = @{}; Like = 'Enterprise Admins of the forest root domain.*not checked' }
    ) {
        $stranger = Get-FixtureObject -Name 'stranger' -Rid '1500'
        Use-ChildState
        Use-Target -Ace (Get-StrangerAce) -Privileged @{ MemberOf = $MemberOf }
        $script:fixtureState.Groups += $stranger

        Test-MtAnssiAdPrivilegedContainerPermission | Should -Be $Want

        Assert-Detail -Result $Like
    }

    It 'passes with the default descriptors, for the units and the site of privileged accounts' {
        Use-Target

        Test-MtAnssiAdPrivilegedContainerPermission | Should -Be $true

        Assert-Detail -Result 'on the 4 organizational units and sites' -Severity 'High'
    }

    It 'fails for linking a GPO to <On>, and leaves out the others' -ForEach @(
        @{ On = 'OU=Tier0,OU=Admin,DC=contoso,DC=com' }
        @{ On = 'OU=Admin,DC=contoso,DC=com' }
        @{ On = 'OU=Domain Controllers,DC=contoso,DC=com' }
        @{ On = 'CN=Paris,CN=Sites,CN=Configuration,DC=contoso,DC=com' }
    ) {
        Use-Target -On $On -Ace (Get-StrangerAce -Mask 0x20 -ObjectType $script:gpLink)

        Test-MtAnssiAdPrivilegedContainerPermission | Should -Be $false

        Assert-Detail -Severity 'High' -Result (
            '^\*\*1 non-privileged permission\(s\) found\*\*[\s\S]*\| GpLink \| High \|')
    }

    It 'judges the unit of a domain controller whose computer object is hidden' {
        $hidden = (Get-FixtureController -Name 'DC2' -Rid '1002').Entry
        $hidden.ServerReference = "CN=DC2,OU=Other,$script:root"
        Use-Target -Ace (Get-StrangerAce) -On 'none' -State @{
            DomainControllers = @($script:dc.Entry, $hidden) }

        Test-MtAnssiAdPrivilegedContainerPermission | Should -Be $false

        Assert-Detail -Result (
            '^\*\*1 non-privileged permission\(s\) found\*\*[\s\S]*OU=Other')
    }

    It 'ignores <Name>, which does not allow linking a GPO' -ForEach @(
        @{ Name = 'creating accounts'; Mask = 0x1; Type = 'bf967aba-0de6-11d0-a285-00aa003049e2' }
        @{ Name = 'resetting passwords'; Mask = 0x100
            Type = '00299570-246d-11d0-a768-00aa006e0529' }
        @{ Name = 'every extended right'; Mask = 0x100; Type = '' }
    ) {
        Use-Target -Ace (Get-StrangerAce -Mask $Mask -ObjectType $Type)

        Test-MtAnssiAdPrivilegedContainerPermission | Should -Be $true
    }

    It 'is skipped when <Name>' -ForEach @(
        @{ Name = 'the permissions of a unit are hidden'; Set = @{ Set = @{ NoDescriptor = $true } }
            Like = '1 of 4 organizational units' }
        @{ Name = 'a unit hides its class'; Set = @{ Set = @{ Class = $null } }
            Like = 'objectClass' }
        @{ Name = 'the domain controllers were not returned'; Like = 'DomainControllers'
            Set = @{ State = @{ DomainControllers = $null } } }
        @{ Name = 'a domain controller entry names no account'
            Like = '1 domain controller entries .*CN=DC2'
            Set = @{ State = @{ DomainControllers = @(
                    @{ ServerReference = 'CN=DC1,OU=Domain Controllers,DC=contoso,DC=com'
                        DistinguishedName = 'CN=NTDS Settings,CN=DC1,CN=Servers,CN=Paris,' +
                        'CN=Sites,CN=Configuration,DC=contoso,DC=com' }
                    @{ ServerReference = ''; DistinguishedName = 'CN=NTDS Settings,CN=DC2' }) } } }
        @{ Name = 'the name of a domain controller entry shows no site'
            Like = '1 domain controller entries .*CN=DC1,CN=Odd'
            Set = @{ State = @{ DomainControllers = @(
                        @{ ServerReference = 'CN=DC1,OU=Domain Controllers,DC=contoso,DC=com'
                            DistinguishedName = 'CN=NTDS Settings,CN=DC1,CN=Odd' }) } } }
        @{ Name = 'no domain controller was returned'; Like = 'No DomainControllers returned'
            Set = @{ State = @{ DomainControllers = @() } } }
    ) {
        Use-Target @Set

        Test-MtAnssiAdPrivilegedContainerPermission | Should -BeNullOrEmpty

        Assert-Detail -Skipped $Like
    }

    Context 'List Object mode' {
        It 'is skipped when dSHeuristics turns the mode on' {
            Use-Target
            $script:fixtureState.Configuration.DsHeuristics = '001'

            Test-MtAnssiAdPrivilegedContainerPermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'List Object mode is enabled'
            Should -Invoke Get-MtADDomainState -ModuleName Maester -ParameterFilter {
                $Categories -contains 'Configuration' }
        }

        It 'passes without a List Object note when dSHeuristics returned no value' {
            Use-Target
            $script:fixtureState.Configuration.DsHeuristics = $null

            Test-MtAnssiAdPrivilegedContainerPermission | Should -Be $true

            Assert-Detail -Without 'List Object mode'
        }

        It 'fails for a right all the same' {
            Use-Target -Ace (Get-StrangerAce)
            $script:fixtureState.Configuration.DsHeuristics = '001'

            Test-MtAnssiAdPrivilegedContainerPermission | Should -Be $false

            Assert-Detail -Result 'List Object mode is enabled'
        }
    }

    Context 'data that could not be read' {
        It 'is skipped when the privileged accounts cannot be listed' {
            Use-PermissionAd -Privileged @{ User = @() }

            Test-MtAnssiAdPrivilegedContainerPermission | Should -BeNullOrEmpty
        }

        It 'is skipped with the error when the directory cannot be read' {
            Use-Target
            Mock Search-MtAnssiAdObjectSecurity -ModuleName Maester -MockWith { throw 'Down.' }

            Test-MtAnssiAdPrivilegedContainerPermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'Down\.'
        }

        It 'names a right that may be legitimate, and is skipped, with an incomplete list' {
            $privileged = @{ Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }
            Use-Target -Ace (
                Get-StrangerAce -Sid "$script:otherDomain-1105") -Privileged $privileged

            Test-MtAnssiAdPrivilegedContainerPermission | Should -BeNullOrEmpty

            Assert-Detail `
                -Skipped "may be legitimate[\s\S]*\| $script:otherDomain-1105 \| GenericAll \|"
        }

        It 'fails for <Name> even with an incomplete list' -ForEach @(
            @{ Name = 'everyone'; Sid = 'S-1-5-11' }
            @{ Name = 'an account of the domain'; Sid = 'S-1-5-21-1-2-3-1500' }
        ) {
            $privileged = @{ Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }
            Use-Target -Ace (Get-StrangerAce -Sid $Sid) -Privileged $privileged

            Test-MtAnssiAdPrivilegedContainerPermission | Should -Be $false
        }
    }

    It 'speaks once of List Object mode: "<Value>" gives <Want>' -ForEach @(
        @{ Value = '001'; Want = $null; Like = 'List Object mode is enabled' }
        @{ Value = ''; Want = $true; Like = 'No non-privileged principals' }
    ) {
        Use-Target
        $script:fixtureState.Configuration = [PSCustomObject]@{ DsHeuristics = $Value }
        $script:like = $Like

        Test-MtAnssiAdPrivilegedContainerPermission | Should -Be $Want

        Should -Invoke Add-MtTestResultDetail -ModuleName Maester -Times 1 -Exactly `
            -ParameterFilter {
            $text = "$Result$SkippedCustomReason"
            [regex]::Matches($text, $script:like).Count -eq 1 -and
            [regex]::Matches($text, 'contents the identity may not list').Count -eq 1 }
        Should -Invoke Get-MtADDomainState -ModuleName Maester -Times 1 -Exactly `
            -ParameterFilter { $Categories -contains 'Configuration' }
    }
}
