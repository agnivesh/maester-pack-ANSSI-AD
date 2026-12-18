BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPermissionFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.086.ps1"
    Import-AnssiPackFile -Path $script:testFile
    Import-AnssiPackFile -Path "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.027.ps1"

    function Test-MtAnssiAdReplicationRightPermission {
        InModuleScope Maester { Test-MtAnssiAdReplicationRightPermission }
    }
    function Test-MtAnssiAdNamingContextPermission {
        InModuleScope Maester { Test-MtAnssiAdNamingContextPermission }
    }

    $script:schema = "CN=Schema,$script:configuration"
    $script:zone = "DC=DomainDnsZones,$script:root"
    $script:forestZone = "DC=ForestDnsZones,$script:root"
    $script:installReplica = '9923a32a-3607-11d2-b9be-0000f87a36b2'
    $script:manageTopology = '1131f6ac-9c07-11d1-f79f-00c04fc2dcd2'

    function Use-Target {
        param([hashtable[]] $Ace = @(), [hashtable] $Privileged = @{}, [string] $On = $script:root,
            [string[]] $Held = @($script:zone, $script:forestZone), [hashtable] $Set = @{},
            [hashtable] $State = @{}, [string] $RootSid = $script:rootSid)
        $more = $State.Clone()
        $more.RootDSE = [PSCustomObject]@{
            DefaultNamingContext       = $script:root
            RootDomainNamingContext    = $script:root
            ConfigurationNamingContext = $script:configuration
            SchemaNamingContext        = $script:schema
            NamingContexts             = @($script:root, $script:configuration) + $Held
        }
        $class = [ordered]@{
            $script:root = 'domainDNS'; $script:configuration = 'configuration'
            $script:schema = 'dMD'; $script:zone = 'domainDNS'; $script:forestZone = 'domainDNS'
        }
        Use-PermissionAd -Privileged $Privileged -State $more -Object @(
            foreach ($dn in $class.Keys) {
                $extra = @(if ($dn -eq $On) { $Ace })
                $option = if ($dn -eq $On) { $Set } else { @{} }
                Get-DirectoryObject -Dn $dn -Class $class[$dn] -Ace $extra -RootSid $RootSid @option
            })
    }
}

Describe 'Test-MtAnssiAdReplicationRightPermission' {
    BeforeEach { Initialize-PrivilegedTest }

    It 'passes with the default descriptors that Microsoft documents' {
        Use-Target

        Test-MtAnssiAdReplicationRightPermission | Should -Be $true

        Assert-Detail -Result 'on the 5 naming context roots' -Severity 'Medium'
    }

    It 'passes in a child domain, although the administrators of the root are not collected' {
        Use-ChildState
        Use-Target

        Test-MtAnssiAdReplicationRightPermission | Should -Be $true

        Assert-Detail -Without 'may be incomplete'
    }

    It 'fails for <Right> held by an account that is not privileged' -ForEach @(
        @{ Right = 'InstallReplica'; Type = '9923a32a-3607-11d2-b9be-0000f87a36b2' }
        @{ Right = 'ManageTopology'; Type = '1131f6ac-9c07-11d1-f79f-00c04fc2dcd2' }
    ) {
        Use-Target -Ace (Get-StrangerAce -Mask 0x100 -ObjectType $Type)

        Test-MtAnssiAdReplicationRightPermission | Should -Be $false

        Assert-Detail -Result "\| $Right \| Medium \|" -Severity 'Medium'
    }

    It 'fails for <Name>, which holds both rights' -ForEach @(
        @{ Name = 'all extended rights'; Mask = 0x100 }
        @{ Name = 'full control'; Mask = 0xF01FF }
    ) {
        Use-Target -Ace (Get-StrangerAce -Mask $Mask)

        Test-MtAnssiAdReplicationRightPermission | Should -Be $false

        Assert-Detail -Result '\| AllExtendedRights \| Medium \|'
    }

    It 'does not give a verdict that 027 contradicts for all extended rights' {
        Use-Target -Ace (Get-StrangerAce -Mask 0x100)

        Test-MtAnssiAdNamingContextPermission | Should -Be $false
        Test-MtAnssiAdReplicationRightPermission | Should -Be $false
    }

    It 'does not report another extended right, which ANSSI-AD-027 judges where it matters' {
        Use-Target -Ace (Get-StrangerAce -Mask 0x100 `
                -ObjectType '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'),
        (Get-StrangerAce -Mask 0x100 -ObjectType 'ccc2dc7d-a6ad-4a7a-8846-c04e3cc53501')

        Test-MtAnssiAdReplicationRightPermission | Should -Be $true
    }

    It 'does not report a right that is not an extended right' {
        Use-Target -Ace (Get-StrangerAce -Mask 0x20 -ObjectType $script:manageTopology)

        Test-MtAnssiAdReplicationRightPermission | Should -Be $true
    }

    It 'does not report an owner that is not privileged, which ANSSI-AD-027 judges' {
        Use-Target -Set @{ Owner = $script:stranger }

        Test-MtAnssiAdReplicationRightPermission | Should -Be $true
    }

    It 'does not report a right that a deny entry in front of it takes away' {
        $deny = @{ Type = 6; Flags = 0; Mask = 0x100; Sid = $script:stranger
            ObjectType = $script:installReplica }
        Use-Target -Ace $deny, (Get-StrangerAce -Mask 0x100 -ObjectType $script:installReplica)

        Test-MtAnssiAdReplicationRightPermission | Should -Be $true
    }

    Context 'an entry for all extended rights behind deny entries' {
        BeforeEach {
            function Get-Deny {
                param([string] $ObjectType, [int] $Mask = 0x100, [int] $Flags = 0)
                $entry = @{ Type = 1; Flags = $Flags; Mask = $Mask; Sid = $script:stranger }
                if ($ObjectType) { $entry.Type = 6; $entry.ObjectType = $ObjectType }
                $entry
            }
        }

        It 'passes when both rights are denied, for mask <Mask>' -ForEach @(
            @{ Mask = 0x100 }, @{ Mask = 0xF01FF }, @{ Mask = 0x10000000 }
        ) {
            Use-Target -Ace (Get-Deny $script:installReplica), (Get-Deny $script:manageTopology),
            (Get-StrangerAce -Mask $Mask)

            Test-MtAnssiAdReplicationRightPermission | Should -Be $true
        }

        It 'fails when only <Name> is denied' -ForEach @(
            @{ Name = 'the replica right'; Type = '9923a32a-3607-11d2-b9be-0000f87a36b2' }
            @{ Name = 'the topology right'; Type = '1131f6ac-9c07-11d1-f79f-00c04fc2dcd2' }
        ) {
            Use-Target -Ace (Get-Deny $Type), (Get-StrangerAce -Mask 0x100)

            Test-MtAnssiAdReplicationRightPermission | Should -Be $false

            Assert-Detail -Result '\| AllExtendedRights \| Medium \|'
        }

        It 'fails when the deny entries come after it or only reach objects below' {
            Use-Target -Ace (Get-Deny $script:installReplica -Flags 0x0A),
            (Get-Deny $script:manageTopology -Flags 0x0A), (Get-StrangerAce -Mask 0x100),
            (Get-Deny '')

            Test-MtAnssiAdReplicationRightPermission | Should -Be $false
        }

        It 'passes behind a deny entry with the generic bit for full control' {
            Use-Target -Ace (Get-Deny '' -Mask 0x10000000),
            (Get-StrangerAce -Mask 0x100 -ObjectType $script:installReplica)

            Test-MtAnssiAdReplicationRightPermission | Should -Be $true
        }
    }

    Context 'entries that objects below the root inherit' {
        It 'passes for an entry that does not apply to the root itself' {
            $ace = Get-StrangerAce -Mask 0x100 -ObjectType $script:installReplica
            $ace.Flags = 0x0A
            Use-Target -Ace $ace

            Test-MtAnssiAdReplicationRightPermission | Should -Be $true
        }

        It 'fails for an entry that applies to the root and is inherited' {
            $ace = Get-StrangerAce -Mask 0x100 -ObjectType $script:installReplica
            $ace.Flags = 0x02
            Use-Target -Ace $ace

            Test-MtAnssiAdReplicationRightPermission | Should -Be $false
        }

        It 'passes when a deny entry on the root alone takes such a right away' {
            $ace = Get-StrangerAce -Mask 0x100 -ObjectType $script:installReplica
            $ace.Flags = 0x02
            $deny = @{ Type = 6; Flags = 0; Mask = 0x100; Sid = $script:stranger
                ObjectType = $script:installReplica }
            Use-Target -Ace $deny, $ace

            Test-MtAnssiAdReplicationRightPermission | Should -Be $true
        }
    }

    It 'fails for the right on the root of <On> too' -ForEach @(
        @{ On = 'CN=Configuration,DC=contoso,DC=com' }
        @{ On = 'CN=Schema,CN=Configuration,DC=contoso,DC=com' }
        @{ On = 'DC=DomainDnsZones,DC=contoso,DC=com' }
        @{ On = 'DC=ForestDnsZones,DC=contoso,DC=com' }
    ) {
        Use-Target -On $On -Ace (Get-StrangerAce -Mask 0x100 -ObjectType $script:installReplica)

        Test-MtAnssiAdReplicationRightPermission | Should -Be $false
    }

    It 'trusts the principals that Windows and the privileged groups give the rights to' {
        Use-Target -Ace (Get-StrangerAce -Mask 0x100 -ObjectType $script:manageTopology `
                -Sid "$script:domainSid-512"), (Get-StrangerAce -Mask 0x100 `
                -ObjectType $script:installReplica -Sid 'S-1-5-32-544'), (Get-StrangerAce `
                -Mask 0x100 -ObjectType $script:manageTopology -Sid 'S-1-5-9')

        Test-MtAnssiAdReplicationRightPermission | Should -Be $true
    }

    It 'is skipped, with its name, for a DNS partition that the controller does not hold' {
        Use-Target -Held $script:zone

        Test-MtAnssiAdReplicationRightPermission | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'does not hold: DC=ForestDnsZones,DC=contoso,DC=com'
    }

    It 'fails beside such a partition' {
        Use-Target -Held $script:zone -Ace (Get-StrangerAce -Mask 0x100)

        Test-MtAnssiAdReplicationRightPermission | Should -Be $false

        Assert-Detail -Result 'does not hold: DC=ForestDnsZones'
    }

    It 'is skipped when the permissions of a root are hidden' {
        Use-Target -Set @{ NoDescriptor = $true }

        Test-MtAnssiAdReplicationRightPermission | Should -BeNullOrEmpty

        Assert-Detail -Skipped '1 of 5 naming context roots'
    }

    Context 'data that could not be read' {
        It 'is skipped when the privileged accounts cannot be listed' {
            Use-PermissionAd -Privileged @{ User = @() }

            Test-MtAnssiAdReplicationRightPermission | Should -BeNullOrEmpty
        }

        It 'is skipped with the error when the directory cannot be read' {
            Use-Target
            Mock Search-MtAnssiAdObjectSecurity -ModuleName Maester -MockWith { throw 'Down.' }

            Test-MtAnssiAdReplicationRightPermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'Down\.'
        }

        It 'names a right that may be legitimate, and is skipped, with an incomplete list' {
            $privileged = @{ Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }
            Use-Target -Ace (Get-StrangerAce -Mask 0x100 -ObjectType $script:installReplica `
                    -Sid "$script:otherDomain-1105") -Privileged $privileged

            Test-MtAnssiAdReplicationRightPermission | Should -BeNullOrEmpty

            Assert-Detail `
                -Skipped "may be legitimate[\s\S]*\| $script:otherDomain-1105 \| InstallReplica \|"
        }

        It 'fails for an account of the domain even with an incomplete list' {
            $privileged = @{ Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }
            Use-Target -Ace (Get-StrangerAce -Mask 0x100 -ObjectType $script:manageTopology) `
                -Privileged $privileged

            Test-MtAnssiAdReplicationRightPermission | Should -Be $false
        }
    }
}
