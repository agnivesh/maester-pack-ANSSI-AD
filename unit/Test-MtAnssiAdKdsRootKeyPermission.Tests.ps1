BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPermissionFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.026.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdKdsRootKeyPermission {
        InModuleScope Maester { Test-MtAnssiAdKdsRootKeyPermission }
    }

    $script:kds = "CN=Group Key Distribution Service,CN=Services,$script:configuration"
    $script:keys = "CN=Master Root Keys,$script:kds"

    function Use-Target {
        param([hashtable[]] $Ace = @(), [hashtable] $Privileged = @{}, [hashtable] $Key = @{},
            [hashtable] $State = @{}, [string] $RootSid = $script:rootSid, [switch] $NoKey)
        $name = "CN=1b7a0f3c-0000-0000-0000-000000000001,$script:keys"
        $set = @{ Dn = $name; Class = 'msKds-ProvRootKey'; Ace = $Ace; RootSid = $RootSid }
        foreach ($item in $Key.Keys) { $set[$item] = $Key[$item] }
        Use-PermissionAd -Privileged $Privileged -State $State -Object @(
            Get-DirectoryObject -Dn $script:kds -Class 'container' -Ace (Get-StrangerAce)
            Get-DirectoryObject -Dn $script:keys -Class 'container'
            if (-not $NoKey) { Get-DirectoryObject @set }
        )
    }
}

Describe 'Test-MtAnssiAdKdsRootKeyPermission' {
    BeforeEach { Initialize-PrivilegedTest }

    It 'passes in a child domain, although the administrators of the root are not collected' {
        Use-ChildState
        Use-Target

        Test-MtAnssiAdKdsRootKeyPermission | Should -Be $true

        Assert-Detail -Without 'may be incomplete'
    }

    It 'passes with the default descriptors that Microsoft documents' {
        Use-Target

        Test-MtAnssiAdKdsRootKeyPermission | Should -Be $true

        Assert-Detail -Result 'on the 2 KDS root keys and their container' -Severity 'Critical'
    }

    It 'passes when the forest has no key yet' {
        Use-Target -NoKey

        Test-MtAnssiAdKdsRootKeyPermission | Should -Be $true
    }

    It 'fails for <Name> held by an account that is not privileged' -ForEach @(
        @{ Name = 'full control'; Ace = @{ Mask = 0xF01FF }; Right = 'GenericAll' }
        @{ Name = 'reading the key itself'; Right = 'ReadKeyData'
            Ace = @{ Mask = 0x110; ObjectType = '26627c27-08a2-0a40-a1b1-8dce85b42993' } }
    ) {
        Use-Target -Ace (Get-StrangerAce @Ace)

        Test-MtAnssiAdKdsRootKeyPermission | Should -Be $false

        Assert-Detail -Result "\| $Right \| Critical \|"
    }

    It 'fails for the control access right on the key data, whoever holds the read right' {
        Use-Target -Ace (Get-StrangerAce -Mask 0x10 -Sid 'S-1-5-11'), (Get-StrangerAce `
                -Mask 0x100 -ObjectType '26627c27-08a2-0a40-a1b1-8dce85b42993')

        Test-MtAnssiAdKdsRootKeyPermission | Should -Be $false

        Assert-Detail -Result '^1 dangerous[\s\S]*\| ReadKeyData \| Critical \|'
    }

    It 'fails for the control access right on the class of the key, which covers the key data' {
        Use-Target -Ace (Get-StrangerAce -Mask 0x100 `
                -ObjectType 'aa02fd41-17e0-4f18-8687-b2239649736b')

        Test-MtAnssiAdKdsRootKeyPermission | Should -Be $false

        Assert-Detail -Result '\| ReadKeyData \| Critical \|'
    }

    It 'does not report a read without the control access right, which the key data needs' {
        Use-Target -Ace (Get-StrangerAce -Mask 0x10), (Get-StrangerAce -Mask 0x10 `
                -ObjectType '26627c27-08a2-0a40-a1b1-8dce85b42993')

        Test-MtAnssiAdKdsRootKeyPermission | Should -Be $true
    }

    It 'trusts the administrators of the forest root domain in a child domain' {
        $trust = [PSCustomObject]@{
            TrustPartner = 'root.com'; TrustAttributes = 0x20; Sid = $script:otherDomain }
        Use-Target -RootSid $script:otherDomain -State @{ Trusts = @($trust) } `
            -Ace (Get-StrangerAce -Sid "$script:otherDomain-512")
        $script:fixtureState.Domain.Forest = 'root.com'

        Test-MtAnssiAdKdsRootKeyPermission | Should -Be $true
    }

    It 'is skipped for an ordinary reader, from whom Windows hides the class and permissions' {
        Use-Target -Key @{ Class = $null; NoDescriptor = $true }

        Test-MtAnssiAdKdsRootKeyPermission | Should -BeNullOrEmpty

        Assert-Detail -Skipped '1 of 2 KDS root keys'
    }

    It 'is skipped when the key container is not found' {
        Use-PermissionAd

        Test-MtAnssiAdKdsRootKeyPermission | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'Not found by the identity that read'
    }

    Context 'List Object mode' {
        It 'is skipped when dSHeuristics is <Value>, which turns the mode on' -ForEach @(
            @{ Value = '001' }, @{ Value = '0010000001000000000200000001130' }
        ) {
            Use-Target
            $script:fixtureState.Configuration.DsHeuristics = $Value

            Test-MtAnssiAdKdsRootKeyPermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'List Object mode is on'
            Should -Invoke Get-MtADDomainState -ModuleName Maester -ParameterFilter {
                $Categories -contains 'Configuration' }
        }

        It 'passes when dSHeuristics is "<Value>", unread: <Unread>' -ForEach @(
            @{ Value = '000'; Unread = $false }, @{ Value = '10'; Unread = $false }
            @{ Value = ''; Unread = $true }, @{ Value = $null; Unread = $true }
        ) {
            Use-Target
            $script:fixtureState.Configuration.DsHeuristics = $Value

            Test-MtAnssiAdKdsRootKeyPermission | Should -Be $true

            if ($Unread) { Assert-Detail -Result 'dSHeuristics returned no value' }
            else { Assert-Detail -Without 'dSHeuristics|List Object' }
        }

        It 'fails for a right all the same' {
            Use-Target -Ace (Get-StrangerAce)
            $script:fixtureState.Configuration.DsHeuristics = '001'

            Test-MtAnssiAdKdsRootKeyPermission | Should -Be $false

            Assert-Detail -Result 'List Object mode is on'
        }
    }

    Context 'data that could not be read' {
        It 'is skipped when the privileged accounts cannot be listed' {
            Use-PermissionAd -Privileged @{ User = @() }

            Test-MtAnssiAdKdsRootKeyPermission | Should -BeNullOrEmpty
        }

        It 'is skipped with the error when the directory cannot be read' {
            Use-Target
            Mock Search-MtAnssiAdObjectSecurity -ModuleName Maester -MockWith { throw 'Down.' }

            Test-MtAnssiAdKdsRootKeyPermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'Down\.'
        }

        It 'names a right that may be legitimate, and is skipped, with an incomplete list' {
            $privileged = @{ Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }
            Use-Target -Ace (
                Get-StrangerAce -Sid "$script:otherDomain-1105") -Privileged $privileged

            Test-MtAnssiAdKdsRootKeyPermission | Should -BeNullOrEmpty

            Assert-Detail `
                -Skipped "may be legitimate[\s\S]*\| $script:otherDomain-1105 \| GenericAll \|"
        }

        It 'fails for <Name> even with an incomplete list' -ForEach @(
            @{ Name = 'everyone'; Sid = 'S-1-5-11' }
            @{ Name = 'an account of the domain'; Sid = 'S-1-5-21-1-2-3-1500' }
        ) {
            $privileged = @{ Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }
            Use-Target -Ace (Get-StrangerAce -Sid $Sid) -Privileged $privileged

            Test-MtAnssiAdKdsRootKeyPermission | Should -Be $false
        }
    }
}
