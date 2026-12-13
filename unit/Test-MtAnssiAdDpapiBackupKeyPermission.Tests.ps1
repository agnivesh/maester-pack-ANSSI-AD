BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPermissionFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.025.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdDpapiBackupKeyPermission {
        InModuleScope Maester { Test-MtAnssiAdDpapiBackupKeyPermission }
    }

    function Use-Target {
        param([hashtable[]] $Ace = @(), [hashtable] $Privileged = @{}, [object[]] $More = @())
        Use-PermissionAd -Privileged $Privileged -Object (@(
                Get-DirectoryObject -Dn "CN=System,$script:root" -Class 'container'
                Get-DirectoryObject -Dn "CN=BCKUPKEY_P Secret,CN=System,$script:root" `
                    -Class 'leaf', 'secret' -Ace $Ace
                Get-DirectoryObject -Dn "CN=BCKUPKEY_PREFERRED Secret,CN=System,$script:root" `
                    -Class 'leaf', 'secret'
                Get-DirectoryObject -Dn "CN=Other Secret,CN=System,$script:root" `
                    -Class 'leaf', 'secret' -Ace (Get-StrangerAce)
            ) + $More)
    }
}

Describe 'Test-MtAnssiAdDpapiBackupKeyPermission' {
    BeforeEach { Initialize-PrivilegedTest }

    It 'passes in a child domain, although the administrators of the root are not collected' {
        Use-ChildState
        Use-Target

        Test-MtAnssiAdDpapiBackupKeyPermission | Should -Be $true

        Assert-Detail -Without 'may be incomplete'
    }

    It 'passes with the default descriptors that Microsoft documents, for the keys alone' {
        Use-Target

        Test-MtAnssiAdDpapiBackupKeyPermission | Should -Be $true

        Assert-Detail -Result 'on the 2 DPAPI backup keys' -Severity 'Critical'
    }

    It 'fails for full control held by an account that is not privileged' {
        Use-Target -Ace (Get-StrangerAce)

        Test-MtAnssiAdDpapiBackupKeyPermission | Should -Be $false

        Assert-Detail -Result '\| CN=BCKUPKEY\\_P Secret,CN=System \|' -Severity 'Critical'
    }

    It 'ignores an inherited right on an attribute that a secret does not have' {
        Use-Target -Ace (Get-StrangerAce -Mask 0x20 `
                -ObjectType 'bf9679c0-0de6-11d0-a285-00aa003049e2')

        Test-MtAnssiAdDpapiBackupKeyPermission | Should -Be $true
    }

    It 'is skipped for an ordinary reader, from whom Windows hides the class and permissions' {
        Use-Target -More @(Get-DirectoryObject -Dn "CN=BCKUPKEY_1 Secret,CN=System,$script:root" `
                -NoDescriptor)

        Test-MtAnssiAdDpapiBackupKeyPermission | Should -BeNullOrEmpty

        Assert-Detail -Skipped '1 of 3 DPAPI backup keys could not be assessed'
    }

    It 'is skipped when no key is found' {
        Use-PermissionAd -Object @(
            Get-DirectoryObject -Dn "CN=System,$script:root" -Class 'container'
            Get-DirectoryObject -Dn "CN=Policies,CN=System,$script:root" -Class 'container')

        Test-MtAnssiAdDpapiBackupKeyPermission | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'No DPAPI backup keys were found'
    }

    Context 'List Object mode' {
        It 'is skipped when dSHeuristics is <Value>, which turns the mode on' -ForEach @(
            @{ Value = '001' }, @{ Value = '0010000001000000000200000001130' }
        ) {
            Use-Target
            $script:fixtureState.Configuration.DsHeuristics = $Value

            Test-MtAnssiAdDpapiBackupKeyPermission | Should -BeNullOrEmpty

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

            Test-MtAnssiAdDpapiBackupKeyPermission | Should -Be $true

            if ($Unread) { Assert-Detail -Result 'dSHeuristics returned no value' }
            else { Assert-Detail -Without 'dSHeuristics|List Object' }
        }

        It 'fails for a right all the same' {
            Use-Target -Ace (Get-StrangerAce)
            $script:fixtureState.Configuration.DsHeuristics = '001'

            Test-MtAnssiAdDpapiBackupKeyPermission | Should -Be $false

            Assert-Detail -Result 'List Object mode is on'
        }
    }

    Context 'data that could not be read' {
        It 'is skipped when the privileged accounts cannot be listed' {
            Use-PermissionAd -Privileged @{ User = @() }

            Test-MtAnssiAdDpapiBackupKeyPermission | Should -BeNullOrEmpty
        }

        It 'is skipped with the error when the directory cannot be read' {
            Use-Target
            Mock Search-MtAnssiAdObjectSecurity -ModuleName Maester -MockWith { throw 'Down.' }

            Test-MtAnssiAdDpapiBackupKeyPermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'Down\.'
        }

        It 'names a right that may be legitimate, and is skipped, with an incomplete list' {
            $privileged = @{ Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }
            Use-Target -Ace (
                Get-StrangerAce -Sid "$script:otherDomain-1105") -Privileged $privileged

            Test-MtAnssiAdDpapiBackupKeyPermission | Should -BeNullOrEmpty

            Assert-Detail `
                -Skipped "may be legitimate[\s\S]*\| $script:otherDomain-1105 \| GenericAll \|"
        }

        It 'fails for <Name> even with an incomplete list' -ForEach @(
            @{ Name = 'everyone'; Sid = 'S-1-5-11' }
            @{ Name = 'an account of the domain'; Sid = 'S-1-5-21-1-2-3-1500' }
        ) {
            $privileged = @{ Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }
            Use-Target -Ace (Get-StrangerAce -Sid $Sid) -Privileged $privileged

            Test-MtAnssiAdDpapiBackupKeyPermission | Should -Be $false
        }
    }
}
