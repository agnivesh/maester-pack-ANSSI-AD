BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPermissionFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.033.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdPrivilegedMemberPermission {
        InModuleScope Maester { Test-MtAnssiAdPrivilegedMemberPermission }
    }

    $script:dc = Get-FixtureController -Name 'DC1' -Rid '1001'

    # Every account and group of the fixture, with the permissions that AdminSDHolder gives them.
    function Use-Target {
        param([hashtable[]] $Ace = @(), [hashtable] $Privileged = @{}, [string] $On = 'alice',
            [hashtable] $Set = @{}, [string[]] $Skip = @(),
            [object[]] $Computer = @($script:dc.Computer),
            [object[]] $Controller = @($script:dc.Entry))
        $given = $Privileged.Clone()
        $given.Group = @(Get-FixtureGroup) + @(Get-FixtureObject -Name 'Tier0' -Rid '1600')
        $given.User = @((Get-FixtureObject -Name 'alice' -Rid '1100'),
            (Get-FixtureObject -Name 'bob' -Rid '1102'))
        if (-not $given.Member) {
            $given.Member = @{ 'Domain Admins' = @('alice', 'Tier0') }
        }
        $given.Computer = $Computer
        Use-PermissionAd -Privileged $given -State @{ DomainControllers = $Controller } -Object @(
            Get-DirectoryObject -Dn $script:dc.Computer.DistinguishedName `
                -Class 'user', 'computer' -Default 'AdminSDHolder' `
                -Ace @(if ($On -eq 'DC1') { $Ace })
            foreach ($item in $given.User + $given.Group) {
                if ($item.Name -in $Skip) { continue }
                $class = if ($item -in $given.User) { 'user' } else { 'group' }
                $extra = @(if ($item.Name -in $On, 'bob') { $Ace })
                $option = if ($item.Name -eq $On) { $Set } else { @{} }
                Get-DirectoryObject -Dn $item.DistinguishedName -Class $class -Ace $extra `
                    -Default 'AdminSDHolder' @option
            })
    }
}

Describe 'Test-MtAnssiAdPrivilegedMemberPermission' {
    BeforeEach { Initialize-PrivilegedTest }

    It 'passes in a child domain, and says that the administrators of the root are left out' {
        Use-ChildState
        Use-Target

        Test-MtAnssiAdPrivilegedMemberPermission | Should -Be $true

        Assert-Detail -Result 'Enterprise Admins of the forest root domain.*not checked here' `
            -Without 'may be'
    }

    It 'does not pass in a child domain when the SID of that group is not known' {
        $script:outsideSid = @{}
        Use-ChildState
        Use-Target

        Test-MtAnssiAdPrivilegedMemberPermission | Should -BeNullOrEmpty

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

        Test-MtAnssiAdPrivilegedMemberPermission | Should -Be $Want

        Assert-Detail -Result $Like
    }

    It 'in a child domain, says that the domain controllers were <Name>' -ForEach @(
        @{ Name = 'not returned'; Controller = $null; Like = 'DomainControllers not returned' }
        @{ Name = 'returned empty'; Controller = @(); Like = 'No DomainControllers returned' }
    ) {
        Use-ChildState
        Use-Target -Controller $Controller

        Test-MtAnssiAdPrivilegedMemberPermission | Should -BeNullOrEmpty

        Assert-Detail -Skipped $Like
    }

    It 'still fails in a child domain when the groups of the account cannot be read' {
        Use-ChildState
        Use-Target -Ace (Get-StrangerAce)
        $script:fixtureState.Groups += Get-FixtureObject -Name 'stranger' -Rid '1500'
        Mock Search-MtAnssiAdDnReference -ModuleName Maester -ParameterFilter {
            $Attribute -eq 'memberOf' } -MockWith { throw 'Down.' }

        Test-MtAnssiAdPrivilegedMemberPermission | Should -Be $false

        Assert-Detail -Result 'may be an administrator through a group of the forest root' `
            -Without 'may be legitimate'
    }

    It 'passes with the permissions of AdminSDHolder, and judges accounts and groups' {
        Use-Target

        Test-MtAnssiAdPrivilegedMemberPermission | Should -Be $true

        Assert-Detail -Result 'on the 12 privileged accounts and groups' -Severity 'Critical'
    }

    It 'accepts a write on member that a deny on the Membership property set takes away' {
        $deny = @{ Type = 6; Flags = 0; Mask = 0x20; Sid = 'S-1-1-0'
            ObjectType = 'bc0ac240-79a9-11d0-9020-00c04fc2d4cf' }
        Use-Target -On 'Tier0' -Ace $deny, (Get-StrangerAce -Mask 0x20 `
                -ObjectType 'bf9679c0-0de6-11d0-a285-00aa003049e2')

        Test-MtAnssiAdPrivilegedMemberPermission | Should -Be $true
    }

    It 'fails for a write of <Attr> on a privileged account' -ForEach @(
        @{ Attr = 'userAccountControl'; Guid = 'bf967a68-0de6-11d0-a285-00aa003049e2'
            Right = 'WriteUserAccountControl'; Level = 'Critical' }
        @{ Attr = 'scriptPath'; Guid = 'bf9679a8-0de6-11d0-a285-00aa003049e2'
            Right = 'WriteScriptPath'; Level = 'High' }
        @{ Attr = 'userPrincipalName'; Guid = '28630ebb-41d5-11d1-a9c1-0000f80367c1'
            Right = 'WriteUserPrincipalName'; Level = 'High' }
    ) {
        Use-Target -Ace (Get-StrangerAce -Mask 0x20 -ObjectType $Guid)

        Test-MtAnssiAdPrivilegedMemberPermission | Should -Be $false

        Assert-Detail -Result "\| $Right \| $Level \|" -Severity $Level
    }

    It 'accepts a write of userAccountControl that a deny on User-Account-Restrictions takes away' {
        $deny = @{ Type = 6; Flags = 0; Mask = 0x20; Sid = 'S-1-1-0'
            ObjectType = '4c164200-20c0-11d0-a768-00aa006e0529' }
        Use-Target -Ace $deny, (Get-StrangerAce -Mask 0x20 `
                -ObjectType 'bf967a68-0de6-11d0-a285-00aa003049e2')

        Test-MtAnssiAdPrivilegedMemberPermission | Should -Be $true
    }

    It 'judges a domain controller whose account Maester did not return' {
        $other = Get-FixtureObject -Name 'PC1' -Rid '1200' -Extra @{ PrimaryGroupId = 515 }
        Use-Target -On 'DC1' -Ace (Get-StrangerAce) -Computer @($other)

        Test-MtAnssiAdPrivilegedMemberPermission | Should -Be $false

        Assert-Detail -Result '\| CN=DC1,OU=Domain Controllers \| .* \| GenericAll \|'
    }

    It 'leaves out such a read-only domain controller, account named: <Named>' -ForEach @(
        @{ Named = $true }, @{ Named = $false }
    ) {
        $rodc = (Get-FixtureController -Name 'RODC1' -Rid '1002' -ReadOnly).Entry
        if (-not $Named) { $rodc.ServerReference = '' }
        Use-Target -Controller @($script:dc.Entry, $rodc)

        Test-MtAnssiAdPrivilegedMemberPermission | Should -Be $true
    }

    It 'is skipped when <Name>' -ForEach @(
        @{ Name = 'no domain controller was returned'; Entry = @()
            Like = 'No DomainControllers returned' }
        @{ Name = 'a domain controller entry names no account'; Like = '1 domain controller entries'
            Entry = @(@{ ServerReference = ''; DistinguishedName = 'CN=NTDS Settings,CN=DC2' }) }
    ) {
        Use-Target -Controller $Entry

        Test-MtAnssiAdPrivilegedMemberPermission | Should -BeNullOrEmpty

        Assert-Detail -Skipped $Like
    }

    It 'fails for <Right> on <On>, and not on an account that is not privileged' -ForEach @(
        @{ On = 'alice'; Right = 'ResetPassword'; Level = 'Critical'
            Ace = @{ Mask = 0x100; ObjectType = '00299570-246d-11d0-a768-00aa006e0529' } }
        @{ On = 'alice'; Right = 'WriteSpn'; Level = 'High'
            Ace = @{ Mask = 0x20; ObjectType = 'f3a64788-5306-11d1-a9c5-0000f80367c1' } }
        @{ On = 'Tier0'; Right = 'WriteMember'; Level = 'Critical'
            Ace = @{ Mask = 0x20; ObjectType = 'bf9679c0-0de6-11d0-a285-00aa003049e2' } }
    ) {
        Use-Target -On $On -Ace (Get-StrangerAce @Ace)

        Test-MtAnssiAdPrivilegedMemberPermission | Should -Be $false

        $row = "\| CN=$On,CN=Users \| [^|]* \| $Right \| $Level"
        Assert-Detail -Result "^\*\*1 non-privileged permission\(s\) found\*\*[\s\S]*$row" `
            -Severity $Level -Without 'bob'
    }

    It 'is skipped when <Name>' -ForEach @(
        @{ Name = 'the permissions of an account are hidden'; Set = @{ Set = @{
                    NoDescriptor = $true } }; Like = '1 of 12 privileged' }
        @{ Name = 'an account is not found'; Set = @{ Skip = @('alice') }
            Like = 'CN=alice,CN=Users \(Not found' }
    ) {
        Use-Target @Set

        Test-MtAnssiAdPrivilegedMemberPermission | Should -BeNullOrEmpty

        Assert-Detail -Skipped $Like
    }

    Context 'data that could not be read' {
        It 'is skipped when the privileged accounts cannot be listed' {
            Use-PermissionAd -Privileged @{ User = @() }

            Test-MtAnssiAdPrivilegedMemberPermission | Should -BeNullOrEmpty
        }

        It 'is skipped with the error when the directory cannot be read' {
            Use-Target
            Mock Search-MtAnssiAdObjectSecurity -ModuleName Maester -MockWith { throw 'Down.' }

            Test-MtAnssiAdPrivilegedMemberPermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'Down\.'
        }

        It 'names a right that may be legitimate, and is skipped, with an incomplete list' {
            $privileged = @{ Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }
            Use-Target -Ace (
                Get-StrangerAce -Sid "$script:otherDomain-1105") -Privileged $privileged

            Test-MtAnssiAdPrivilegedMemberPermission | Should -BeNullOrEmpty

            Assert-Detail `
                -Skipped "may be legitimate[\s\S]*\| $script:otherDomain-1105 \| GenericAll \|"
        }

        It 'fails for <Name> even with an incomplete list' -ForEach @(
            @{ Name = 'everyone'; Sid = 'S-1-5-11' }
            @{ Name = 'an account of the domain'; Sid = 'S-1-5-21-1-2-3-1500' }
        ) {
            $privileged = @{ Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }
            Use-Target -Ace (Get-StrangerAce -Sid $Sid) -Privileged $privileged

            Test-MtAnssiAdPrivilegedMemberPermission | Should -Be $false
        }
    }

    It 'speaks once of List Object mode: "<Value>" gives <Want>' -ForEach @(
        @{ Value = '001'; Want = $null; Like = 'List Object mode is enabled' }
        @{ Value = ''; Want = $true; Like = 'No non-privileged principals' }
    ) {
        Use-Target
        $script:fixtureState.Configuration = [PSCustomObject]@{ DsHeuristics = $Value }
        $script:like = $Like

        Test-MtAnssiAdPrivilegedMemberPermission | Should -Be $Want

        Should -Invoke Add-MtTestResultDetail -ModuleName Maester -Times 1 -Exactly `
            -ParameterFilter {
            $text = "$Result$SkippedCustomReason"
            [regex]::Matches($text, $script:like).Count -eq 1 -and
            [regex]::Matches($text, 'contents the identity may not list').Count -eq 1 }
        Should -Invoke Get-MtADDomainState -ModuleName Maester -Times 1 -Exactly `
            -ParameterFilter { $Categories -contains 'Configuration' }
    }
}
