BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPermissionFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.027.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdNamingContextPermission {
        InModuleScope Maester { Test-MtAnssiAdNamingContextPermission }
    }

    $script:schema = "CN=Schema,$script:configuration"
    $script:zone = "DC=DomainDnsZones,$script:root"
    $script:forestZone = "DC=ForestDnsZones,$script:root"

    # What adprep adds to the domain root for Key Admins and Enterprise Key Admins at revision 16.
    $script:adprep = foreach ($rid in 526, 527) {
        @{ Type = 5; Flags = 2; Mask = 0x30; Sid = "$script:domainSid-$rid"
            ObjectType = '5b47d60f-6090-40b2-9f37-2a4de88f3063' }
    }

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
                $extra = @(if ($dn -eq $script:root) { $script:adprep }) +
                @(if ($dn -eq $On) { $Ace })
                $option = if ($dn -eq $On) { $Set } else { @{} }
                Get-DirectoryObject -Dn $dn -Class $class[$dn] -Ace $extra -RootSid $RootSid @option
            })
    }
}

Describe 'Test-MtAnssiAdNamingContextPermission' {
    BeforeEach { Initialize-PrivilegedTest }

    It 'passes in a child domain, although the administrators of the root are not collected' {
        Use-ChildState
        Use-Target

        Test-MtAnssiAdNamingContextPermission | Should -Be $true

        Assert-Detail -Without 'may be incomplete'
    }

    It 'passes with the default descriptors that Microsoft documents' {
        Use-Target

        Test-MtAnssiAdNamingContextPermission | Should -Be $true

        Assert-Detail -Result 'on the 5 naming context roots' -Severity 'Critical'
    }

    It 'fails for <Name> held by an account that is not privileged' -ForEach @(
        @{ Name = 'full control'; Ace = @{ Mask = 0xF01FF }; Right = 'GenericAll'
            Level = 'Critical' }
        @{ Name = 'replicating the secrets'; Right = 'Replication'; Level = 'Critical'
            Ace = @{ Mask = 0x100; ObjectType = '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' } }
        @{ Name = 'creating objects'; Ace = @{ Mask = 0x1 }; Right = 'CreateChild'; Level = 'High' }
    ) {
        Use-Target -Ace (Get-StrangerAce @Ace)

        Test-MtAnssiAdNamingContextPermission | Should -Be $false

        Assert-Detail -Result "\| $Right \| $Level \|" -Severity $Level
    }

    It 'fails for <Right> on <On>, which passes the entry on to objects below' -ForEach @(
        @{ Right = 'WriteMember'; On = 'DC=contoso,DC=com'
            Type = 'bf9679c0-0de6-11d0-a285-00aa003049e2' }
        @{ Right = 'GpLink'; On = 'CN=Configuration,DC=contoso,DC=com'
            Type = 'f30e3bbe-9ff0-11d1-b603-0000f80367c1' }
        @{ Right = 'GpoFilePath'; On = 'DC=contoso,DC=com'
            Type = 'f30e3bc1-9ff0-11d1-b603-0000f80367c1' }
    ) {
        $ace = Get-StrangerAce -Mask 0x20 -ObjectType $Type
        $ace.Flags = 2
        Use-Target -On $On -Ace $ace

        Test-MtAnssiAdNamingContextPermission | Should -Be $false

        Assert-Detail -Result "\| $Right \| Critical \|"
    }

    It 'accepts such an entry when <Name>' -ForEach @(
        @{ Name = 'it stays on the root'; Flags = 0; On = 'CN=Configuration,DC=contoso,DC=com' }
        @{ Name = 'it is on a DNS partition'; Flags = 2; On = 'DC=ForestDnsZones,DC=contoso,DC=com'
            Type = 'bf9679c0-0de6-11d0-a285-00aa003049e2' }
        @{ Name = 'it is a link right on a DNS partition'; Flags = 2
            On = 'DC=DomainDnsZones,DC=contoso,DC=com' }
    ) {
        if (-not $Type) { $Type = 'f30e3bbe-9ff0-11d1-b603-0000f80367c1' }
        $ace = Get-StrangerAce -Mask 0x20 -ObjectType $Type
        $ace.Flags = $Flags
        Use-Target -On $On -Ace $ace

        Test-MtAnssiAdNamingContextPermission | Should -Be $true
    }

    It 'fails for an account that hides its inherited right behind a deny on the root alone' {
        $allow = Get-StrangerAce -Mask 0x40000
        $allow.Flags = 2
        $deny = @{ Type = 1; Flags = 0; Mask = 0x40000; Sid = 'S-1-1-0' }
        Use-Target -Set @{ Default = 'none' } -Ace $deny, $allow

        Test-MtAnssiAdNamingContextPermission | Should -Be $false

        Assert-Detail -Result '\| WriteDacl \| Critical \|'
    }

    It 'fails for creating objects on a DNS partition' {
        Use-Target -On 'DC=DomainDnsZones,DC=contoso,DC=com' -Ace (Get-StrangerAce -Mask 0x1)

        Test-MtAnssiAdNamingContextPermission | Should -Be $false

        Assert-Detail -Result '\| CreateChild \| High \|'
    }

    It 'fails for a direct Replication grant on <On>' -ForEach @(
        @{ On = 'DC=DomainDnsZones,DC=contoso,DC=com' }
        @{ On = 'DC=ForestDnsZones,DC=contoso,DC=com' }
    ) {
        Use-Target -On $On -Ace (Get-StrangerAce -Mask 0x100 `
                -ObjectType '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2')

        Test-MtAnssiAdNamingContextPermission | Should -Be $false

        Assert-Detail -Result '\| Replication \| Critical \|'
    }

    It 'does not report an inherit-only Replication grant on a DNS partition scoped to user' {
        $ace = Get-StrangerAce -Mask 0x100 `
            -ObjectType '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'
        $ace.Flags = 10
        $ace.InheritedObjectType = 'bf967aba-0de6-11d0-a285-00aa003049e2'
        Use-Target -On 'DC=DomainDnsZones,DC=contoso,DC=com' -Ace $ace

        Test-MtAnssiAdNamingContextPermission | Should -Be $true
    }

    It 'fails for an inherit-only gPLink grant on the domain root scoped to descendant organizational units' {
        $ace = Get-StrangerAce -Mask 0x20 `
            -ObjectType 'f30e3bbe-9ff0-11d1-b603-0000f80367c1'
        $ace.Flags = 10
        $ace.InheritedObjectType = 'bf967aa5-0de6-11d0-a285-00aa003049e2'
        Use-Target -Ace $ace

        Test-MtAnssiAdNamingContextPermission | Should -Be $false

        Assert-Detail -Result '\| GpLink \| Critical \|'
    }

    It 'does not report the replication right without the secrets' {
        Use-Target -Ace (Get-StrangerAce -Mask 0x100 `
                -ObjectType '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2')

        Test-MtAnssiAdNamingContextPermission | Should -Be $true
    }

    It 'judges the root of <On> too' -ForEach @(
        @{ On = 'CN=Configuration,DC=contoso,DC=com' }
        @{ On = 'CN=Schema,CN=Configuration,DC=contoso,DC=com' }
        @{ On = 'DC=DomainDnsZones,DC=contoso,DC=com' }
        @{ On = 'DC=ForestDnsZones,DC=contoso,DC=com' }
    ) {
        Use-Target -On $On -Ace (Get-StrangerAce)

        Test-MtAnssiAdNamingContextPermission | Should -Be $false
    }

    It 'is skipped, with its name, for a DNS partition that the controller does not hold' {
        Use-Target -Held $script:zone

        Test-MtAnssiAdNamingContextPermission | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'does not hold: DC=ForestDnsZones,DC=contoso,DC=com'
    }

    It 'fails beside such a partition' {
        Use-Target -Held $script:zone -Ace (Get-StrangerAce)

        Test-MtAnssiAdNamingContextPermission | Should -Be $false

        Assert-Detail -Result 'does not hold: DC=ForestDnsZones'
    }

    It 'trusts the Enterprise Admins of the root in a child domain, not those of others' {
        $trust = [PSCustomObject]@{
            TrustPartner = 'root.com'; TrustAttributes = 0x20; Sid = $script:otherDomain }
        Use-Target -RootSid $script:otherDomain -State @{ Trusts = @($trust) }
        $script:fixtureState.Domain.Forest = 'root.com'

        Test-MtAnssiAdNamingContextPermission | Should -Be $true
    }

    It 'is skipped when the permissions of a root are hidden' {
        Use-Target -Set @{ NoDescriptor = $true }

        Test-MtAnssiAdNamingContextPermission | Should -BeNullOrEmpty

        Assert-Detail -Skipped '1 of 5 naming context roots'
    }

    Context 'data that could not be read' {
        It 'is skipped when the privileged accounts cannot be listed' {
            Use-PermissionAd -Privileged @{ User = @() }

            Test-MtAnssiAdNamingContextPermission | Should -BeNullOrEmpty
        }

        It 'is skipped with the error when the directory cannot be read' {
            Use-Target
            Mock Search-MtAnssiAdObjectSecurity -ModuleName Maester -MockWith { throw 'Down.' }

            Test-MtAnssiAdNamingContextPermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'Down\.'
        }

        It 'names a right that may be legitimate, and is skipped, with an incomplete list' {
            $privileged = @{ Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }
            Use-Target -Ace (
                Get-StrangerAce -Sid "$script:otherDomain-1105") -Privileged $privileged

            Test-MtAnssiAdNamingContextPermission | Should -BeNullOrEmpty

            Assert-Detail `
                -Skipped "may be legitimate[\s\S]*\| $script:otherDomain-1105 \| GenericAll \|"
        }

        It 'fails for <Name> even with an incomplete list' -ForEach @(
            @{ Name = 'everyone'; Sid = 'S-1-5-11' }
            @{ Name = 'an account of the domain'; Sid = 'S-1-5-21-1-2-3-1500' }
        ) {
            $privileged = @{ Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }
            Use-Target -Ace (Get-StrangerAce -Sid $Sid) -Privileged $privileged

            Test-MtAnssiAdNamingContextPermission | Should -Be $false
        }
    }
}
