BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPermissionFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.028.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdSchemaPermission {
        InModuleScope Maester { Test-MtAnssiAdSchemaPermission }
    }

    $script:schema = "CN=Schema,$script:configuration"

    function Use-Target {
        param([hashtable[]] $Ace = @(), [hashtable] $Privileged = @{}, [hashtable[]] $RootAce = @(),
            [object[]] $More = @())
        $admin = @{ Type = 0; Flags = 0; Mask = 0xF01FF; Sid = "$script:rootSid-518" }
        $read = @{ Type = 0; Flags = 0; Mask = 0x20094; Sid = 'S-1-5-11' }
        $owner = "$script:rootSid-518"
        Use-PermissionAd -Privileged $Privileged -Object (@(
                Get-DirectoryObject -Dn $script:schema -Class 'dMD' -Owner $owner -Ace $RootAce
                Get-DirectoryObject -Dn "CN=User,$script:schema" -Class 'classSchema' `
                    -Owner $owner -Ace (@($admin, $read) + $Ace)
                Get-DirectoryObject -Dn "CN=Member,$script:schema" -Class 'attributeSchema' `
                    -Owner $owner -Ace $admin, $read
            ) + $More)
    }
}

Describe 'Test-MtAnssiAdSchemaPermission' {
    BeforeEach { Initialize-PrivilegedTest }

    It 'passes in a child domain, although the administrators of the root are not collected' {
        Use-ChildState
        Use-Target

        Test-MtAnssiAdSchemaPermission | Should -Be $true

        Assert-Detail -Without 'may be incomplete'
    }

    It 'passes when only Schema Admins and the default entries have rights' {
        Use-Target

        Test-MtAnssiAdSchemaPermission | Should -Be $true

        Assert-Detail -Result 'on the 3 schema objects' -Severity 'Critical'
    }

    It 'fails for <Name>' -ForEach @(
        @{ Name = 'full control of a class'; Set = @{ Ace = @{ Mask = 0xF01FF } }
            Right = 'GenericAll'; Level = 'Critical' }
        @{ Name = 'the default permissions of a class'; Right = 'WriteDefaultPermission'
            Set = @{ Ace = @{ Mask = 0x20; ObjectType = '807a6d30-1669-11d0-a064-00aa006c33ed' } }
            Level = 'Critical' }
        @{ Name = 'creating schema objects'; Set = @{ RootAce = @{ Mask = 0x1 } }
            Right = 'CreateChild'; Level = 'High' }
    ) {
        $splat = @{}
        foreach ($key in $Set.Keys) {
            $entry = $Set[$key]
            $splat[$key] = Get-StrangerAce @entry
        }
        Use-Target @splat

        Test-MtAnssiAdSchemaPermission | Should -Be $false

        Assert-Detail -Result "\| $Right \| $Level \|" -Severity $Level
    }

    It 'is skipped with the number when the class or the permissions of an object are hidden' {
        Use-Target -More @(
            Get-DirectoryObject -Dn "CN=A,$script:schema" -Default 'container'
            Get-DirectoryObject -Dn "CN=B,$script:schema" -Class 'classSchema' -NoDescriptor)

        Test-MtAnssiAdSchemaPermission | Should -BeNullOrEmpty

        Assert-Detail -Skipped '2 of 5 schema objects could not be assessed'
    }

    It 'judges an object that is only partly assessed, and counts it' {
        Use-Target -Ace (Get-StrangerAce)
        Mock Get-MtAnssiAdClassProblem -ModuleName Maester -MockWith { 'Partly read.' }

        Test-MtAnssiAdSchemaPermission | Should -Be $false

        Assert-Detail -Result '3 of 3 schema objects could not be assessed, or only in part'
    }

    It 'fails beside an object that was not read, and counts it' {
        Use-Target -Ace (Get-StrangerAce) -More @(
            Get-DirectoryObject -Dn "CN=B,$script:schema" -Class 'classSchema' -NoDescriptor)

        Test-MtAnssiAdSchemaPermission | Should -Be $false

        Assert-Detail -Result '1 of 4 schema objects could not be assessed'
    }

    Context 'List Object mode' {
        It 'is skipped when dSHeuristics is <Value>, which turns the mode on' -ForEach @(
            @{ Value = '001' }, @{ Value = '0010000001000000000200000001130' }
        ) {
            Use-Target
            $script:fixtureState.Configuration.DsHeuristics = $Value

            Test-MtAnssiAdSchemaPermission | Should -BeNullOrEmpty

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

            Test-MtAnssiAdSchemaPermission | Should -Be $true

            if ($Unread) { Assert-Detail -Result 'dSHeuristics returned no value' }
            else { Assert-Detail -Without 'dSHeuristics|List Object' }
        }

        It 'fails for a right all the same' {
            Use-Target -Ace (Get-StrangerAce)
            $script:fixtureState.Configuration.DsHeuristics = '001'

            Test-MtAnssiAdSchemaPermission | Should -Be $false

            Assert-Detail -Result 'List Object mode is on'
        }
    }

    Context 'data that could not be read' {
        It 'is skipped when the privileged accounts cannot be listed' {
            Use-PermissionAd -Privileged @{ User = @() }

            Test-MtAnssiAdSchemaPermission | Should -BeNullOrEmpty
        }

        It 'is skipped with the error when the directory cannot be read' {
            Use-Target
            Mock Search-MtAnssiAdObjectSecurity -ModuleName Maester -MockWith { throw 'Down.' }

            Test-MtAnssiAdSchemaPermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'Down\.'
        }

        It 'names a right that may be legitimate, and is skipped, with an incomplete list' {
            $privileged = @{ Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }
            Use-Target -Ace (
                Get-StrangerAce -Sid "$script:otherDomain-1105") -Privileged $privileged

            Test-MtAnssiAdSchemaPermission | Should -BeNullOrEmpty

            Assert-Detail `
                -Skipped "may be legitimate[\s\S]*\| $script:otherDomain-1105 \| GenericAll \|"
        }

        It 'fails for <Name> even with an incomplete list' -ForEach @(
            @{ Name = 'everyone'; Sid = 'S-1-5-11' }
            @{ Name = 'an account of the domain'; Sid = 'S-1-5-21-1-2-3-1500' }
        ) {
            $privileged = @{ Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }
            Use-Target -Ace (Get-StrangerAce -Sid $Sid) -Privileged $privileged

            Test-MtAnssiAdSchemaPermission | Should -Be $false
        }
    }
}
