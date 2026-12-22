BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPermissionFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.022.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdAdminSdHolderPermission {
        InModuleScope Maester { Test-MtAnssiAdAdminSdHolderPermission }
    }

    function Use-Target {
        param([hashtable[]] $Ace = @(), [hashtable] $Privileged = @{}, [hashtable] $Set = @{})
        Use-PermissionAd -Privileged $Privileged -Object @(
            Get-DirectoryObject -Dn "CN=AdminSDHolder,CN=System,$script:root" -Class 'container' `
                -Default 'AdminSDHolder' -Ace $Ace @Set)
    }
}

Describe 'Test-MtAnssiAdAdminSdHolderPermission' {
    BeforeEach { Initialize-PrivilegedTest }

    It 'passes in a child domain, although the administrators of the root are not collected' {
        Use-ChildState
        Use-Target

        Test-MtAnssiAdAdminSdHolderPermission | Should -Be $true

        Assert-Detail -Without 'may be incomplete'
    }

    It 'passes with the default descriptor that Microsoft documents' {
        Use-Target

        Test-MtAnssiAdAdminSdHolderPermission | Should -Be $true

        Assert-Detail -Result 'read by the pack as CONTOSO' -Severity 'Critical'
    }

    It 'fails for <Name> held by an account that is not privileged' -ForEach @(
        @{ Name = 'full control'; Ace = @{ Mask = 0xF01FF }; Right = 'GenericAll'
            Level = 'Critical' }
        @{ Name = 'a right on group members, which only groups have'; Right = 'WriteMember'
            Ace = @{ Mask = 0x20; ObjectType = 'bf9679c0-0de6-11d0-a285-00aa003049e2' }
            Level = 'Critical' }
        @{ Name = 'a password reset, which only accounts have'; Right = 'ResetPassword'
            Ace = @{ Mask = 0x100; ObjectType = '00299570-246d-11d0-a768-00aa006e0529' }
            Level = 'Critical' }
        @{ Name = 'a write on the class of users'; Right = 'GenericWrite'; Level = 'Critical'
            Ace = @{ Mask = 0x20; ObjectType = 'bf967aba-0de6-11d0-a285-00aa003049e2' } }
        @{ Name = 'a write on the class of computers'; Right = 'GenericWrite'; Level = 'Critical'
            Ace = @{ Mask = 0x20; ObjectType = 'bf967a86-0de6-11d0-a285-00aa003049e2' } }
        @{ Name = 'the service principal name'; Right = 'WriteSpn'; Level = 'High'
            Ace = @{ Mask = 0x20; ObjectType = 'f3a64788-5306-11d1-a9c5-0000f80367c1' } }
        @{ Name = 'a write of userAccountControl, which only accounts have'
            Right = 'WriteUserAccountControl'; Level = 'Critical'
            Ace = @{ Mask = 0x20; ObjectType = 'bf967a68-0de6-11d0-a285-00aa003049e2' } }
        @{ Name = 'a write of scriptPath, which only accounts have'; Right = 'WriteScriptPath'
            Level = 'High'
            Ace = @{ Mask = 0x20; ObjectType = 'bf9679a8-0de6-11d0-a285-00aa003049e2' } }
        @{ Name = 'a write of userPrincipalName, which only accounts have'
            Right = 'WriteUserPrincipalName'; Level = 'High'
            Ace = @{ Mask = 0x20; ObjectType = '28630ebb-41d5-11d1-a9c1-0000f80367c1' } }
    ) {
        Use-Target -Ace (Get-StrangerAce @Ace)

        Test-MtAnssiAdAdminSdHolderPermission | Should -Be $false

        Assert-Detail -Severity $Level -Result (
            "\*\*1 non-privileged permission\(s\) found\*\*[\s\S]*\| $Right \| $Level \|")
    }

    It 'reports an owner that is not privileged' {
        Use-Target -Set @{ Owner = $script:stranger }

        Test-MtAnssiAdAdminSdHolderPermission | Should -Be $false

        Assert-Detail -Result '\| Owner \| Critical \|'
    }

    It 'explains the rights of an Exchange group' {
        $group = @(Get-FixtureGroup) +
        @(Get-FixtureObject -Name 'Exchange Trusted Subsystem' -Rid '1500')
        Use-Target -Ace (Get-StrangerAce) -Privileged @{ Group = $group }

        Test-MtAnssiAdAdminSdHolderPermission | Should -Be $false

        Assert-Detail -Result 'split permissions'
    }

    It 'is skipped when <Name>' -ForEach @(
        @{ Name = 'the permissions are hidden'; Set = @{ NoDescriptor = $true }
            Like = 'descriptor was not returned' }
        @{ Name = 'the class is hidden'; Set = @{ Class = $null }; Like = 'objectClass' }
    ) {
        $object = @{ Dn = "CN=AdminSDHolder,CN=System,$script:root"; Class = 'container' }
        foreach ($key in $Set.Keys) { $object[$key] = $Set[$key] }
        Use-PermissionAd -Object @(Get-DirectoryObject @object -Default 'AdminSDHolder')

        Test-MtAnssiAdAdminSdHolderPermission | Should -BeNullOrEmpty

        Assert-Detail -Skipped $Like
    }

    It 'is skipped when the object is not found' {
        Use-PermissionAd

        Test-MtAnssiAdAdminSdHolderPermission | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'Not found by the identity that read'
    }

    It 'reads the object by its name, so List Object mode does not matter: "<Value>"' -ForEach @(
        @{ Value = '001' }, @{ Value = $null }
    ) {
        Use-Target
        $script:fixtureState.Configuration.DsHeuristics = $Value

        Test-MtAnssiAdAdminSdHolderPermission | Should -Be $true

        Assert-Detail -Without 'List Object|dSHeuristics'
    }

    It 'accepts an inherited right that a deny on AdminSDHolder itself takes away' {
        $allow = Get-StrangerAce -Mask 0x40000
        $allow.Flags = 2
        $deny = @{ Type = 1; Flags = 0; Mask = 0x40000; Sid = 'S-1-1-0' }
        Use-Target -Ace $deny, $allow

        Test-MtAnssiAdAdminSdHolderPermission | Should -Be $true
    }

    It 'fails for <Name> when a privileged group holds Domain Users, and says so' -ForEach @(
        @{ Name = 'Domain Users'; Sid = 'S-1-5-21-1-2-3-513' }
        @{ Name = 'one of these accounts'; Sid = 'S-1-5-21-1-2-3-1102' }
    ) {
        $privileged = @{
            Group  = @(Get-FixtureGroup) + @(Get-FixtureObject -Name 'Domain Users' -Rid '513')
            User   = @((Get-FixtureObject -Name 'alice' -Rid '1100'),
                (Get-FixtureObject -Name 'bob' -Rid '1102'))
            Member = @{ 'Domain Admins' = @('alice'); 'Print Operators' = @('Domain Users') }
        }
        Use-Target -Ace (Get-StrangerAce -Sid $Sid) -Privileged $privileged

        Test-MtAnssiAdAdminSdHolderPermission | Should -Be $false

        Assert-Detail -Result 'Domain Users is nested in the privileged group Print Operators'
    }

    It 'fails for an ordinary account although another hides its primary group' {
        $privileged = @{
            User         = @((Get-FixtureObject -Name 'alice' -Rid '1100'),
                (Get-FixtureObject -Name 'bob' -Rid '1102'))
            PrimaryGroup = @{ bob = $null }
        }
        Use-Target -Ace (Get-StrangerAce) -Privileged $privileged

        Test-MtAnssiAdAdminSdHolderPermission | Should -Be $false
    }

    Context 'data that could not be read' {
        It 'is skipped when the privileged accounts cannot be listed' {
            Use-PermissionAd -Privileged @{ User = @() }

            Test-MtAnssiAdAdminSdHolderPermission | Should -BeNullOrEmpty
        }

        It 'is skipped with the error when the directory cannot be read' {
            Use-Target
            Mock Search-MtAnssiAdObjectSecurity -ModuleName Maester -MockWith { throw 'Down.' }

            Test-MtAnssiAdAdminSdHolderPermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'Down\.'
        }

        It 'names a right that may be legitimate, and is skipped, with an incomplete list' {
            $privileged = @{ Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }
            Use-Target -Ace (
                Get-StrangerAce -Sid "$script:otherDomain-1105") -Privileged $privileged

            Test-MtAnssiAdAdminSdHolderPermission | Should -BeNullOrEmpty

            Assert-Detail `
                -Skipped "may be legitimate[\s\S]*\| $script:otherDomain-1105 \| GenericAll \|"
        }

        It 'fails for <Name> even with an incomplete list' -ForEach @(
            @{ Name = 'everyone'; Sid = 'S-1-5-11' }
            @{ Name = 'an account of the domain'; Sid = 'S-1-5-21-1-2-3-1500' }
        ) {
            $privileged = @{ Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }
            Use-Target -Ace (Get-StrangerAce -Sid $Sid) -Privileged $privileged

            Test-MtAnssiAdAdminSdHolderPermission | Should -Be $false
        }
    }
}
