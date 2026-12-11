BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function New-Evidence {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param()
        [PSCustomObject]@{
            ResolvedServer       = 'dc1.contoso.com'
            TlsMode              = 'Ldaps'
            SkipCertificateCheck = $false
            DefaultNamingContext = 'DC=contoso,DC=com'
        }
    }

    function Read-Map {
        param([object] $Evidence)
        $state = [PSCustomObject]@{ ProtocolEvidence = $Evidence }
        InModuleScope Maester -Parameters @{ State = $state } {
            param($State)
            Read-MtAnssiAdGroupMemberMap -State $State
        }
    }

    function Use-Directory {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith {
            @(
                [PSCustomObject]@{
                    DistinguishedName = 'CN=Domain Admins,CN=Users,DC=contoso,DC=com'
                    Attribute         = @{ member = @('CN=alice,CN=Users,DC=contoso,DC=com') }
                }
                [PSCustomObject]@{
                    DistinguishedName = 'CN=Empty,CN=Users,DC=contoso,DC=com'
                    Attribute         = @{}
                }
            )
        }
        Mock Search-MtAnssiAdLdapUser -ModuleName Maester -MockWith {
            @(
                [PSCustomObject]@{
                    DistinguishedName = 'CN=alice,CN=Users,DC=contoso,DC=com'
                    Name = 'alice'; UserAccountControl = 512; PrimaryGroupId = 513
                }
                [PSCustomObject]@{
                    DistinguishedName = 'CN=bob,CN=Users,DC=contoso,DC=com'
                    Name = 'bob'; UserAccountControl = 512; PrimaryGroupId = $null
                }
            )
        }
    }
}

Describe 'Read-MtAnssiAdGroupMemberMap' {
    BeforeEach {
        InModuleScope Maester { $script:MtAnssiAdMemberCache = $null }
    }

    It 'returns the members of every group, and an empty list for a group without members' {
        Use-Directory

        $map = Read-Map -Evidence (New-Evidence)

        @($map.Member['cn=domain admins,cn=users,dc=contoso,dc=com']) |
            Should -Be @('CN=alice,CN=Users,DC=contoso,DC=com')
        $map.Member.ContainsKey('CN=Empty,CN=Users,DC=contoso,DC=com') | Should -BeTrue
        @($map.Member['CN=Empty,CN=Users,DC=contoso,DC=com']).Count | Should -Be 0
    }

    It 'lists the groups returned without a member attribute' {
        Use-Directory

        $map = Read-Map -Evidence (New-Evidence)

        $map.NoMember.Contains('cn=empty,cn=users,dc=contoso,dc=com') | Should -BeTrue
        $map.NoMember.Contains('CN=Domain Admins,CN=Users,DC=contoso,DC=com') | Should -BeFalse
    }

    It 'returns the primary group of each user, $null when it was not read' {
        Use-Directory

        $map = Read-Map -Evidence (New-Evidence)

        $map.PrimaryGroup['CN=alice,CN=Users,DC=contoso,DC=com'] | Should -Be 513
        $map.PrimaryGroup.ContainsKey('CN=bob,CN=Users,DC=contoso,DC=com') | Should -BeTrue
        $map.PrimaryGroup['CN=bob,CN=Users,DC=contoso,DC=com'] | Should -BeNullOrEmpty
    }

    It 'reads the members of every group with one search' {
        Use-Directory

        $null = Read-Map -Evidence (New-Evidence)

        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly -ParameterFilter {
            $Filter -eq '(objectClass=group)' -and ($Attribute -join ',') -eq 'member'
        }
        Should -Invoke Search-MtAnssiAdLdapUser -ModuleName Maester -Times 1 -Exactly
    }

    Context 'cache for one run' {
        It 'reads once for the same connection evidence' {
            Use-Directory
            $evidence = New-Evidence

            $null = Read-Map -Evidence $evidence
            $null = Read-Map -Evidence $evidence

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly
            Should -Invoke Search-MtAnssiAdLdapUser -ModuleName Maester -Times 1 -Exactly
        }

        It 'reads again for another evidence object, even with the same values' {
            Use-Directory

            $null = Read-Map -Evidence (New-Evidence)
            $null = Read-Map -Evidence (New-Evidence)

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 2 -Exactly
        }

        It 'does not keep a failed read: the next call reads again' {
            $evidence = New-Evidence
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'Server down.' }

            { Read-Map -Evidence $evidence } | Should -Throw '*Server down*'

            Use-Directory
            $map = Read-Map -Evidence $evidence
            @($map.Member['CN=Domain Admins,CN=Users,DC=contoso,DC=com']).Count | Should -Be 1
        }

        It 'does not keep the groups when the read of the users fails' {
            $evidence = New-Evidence
            Use-Directory
            Mock Search-MtAnssiAdLdapUser -ModuleName Maester -MockWith { throw 'No users.' }

            { Read-Map -Evidence $evidence } | Should -Throw '*No users*'

            Use-Directory
            $map = Read-Map -Evidence $evidence

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 2 -Exactly
            $map.PrimaryGroup['CN=alice,CN=Users,DC=contoso,DC=com'] | Should -Be 513
        }
    }
}
