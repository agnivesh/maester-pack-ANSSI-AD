BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Head {
        param([AllowNull()] [object] $RootDse)
        InModuleScope Maester -Parameters @{ RootDse = $RootDse } {
            param($RootDse)
            Get-MtAnssiAdNamingContextHead -RootDse $RootDse
        }
    }

    function Get-RootDseFixture {
        param([string[]] $NamingContext = @())
        [PSCustomObject]@{
            DefaultNamingContext       = 'DC=child,DC=contoso,DC=com'
            ConfigurationNamingContext = 'CN=Configuration,DC=contoso,DC=com'
            SchemaNamingContext        = 'CN=Schema,CN=Configuration,DC=contoso,DC=com'
            RootDomainNamingContext    = 'DC=contoso,DC=com'
            NamingContexts             = $NamingContext
        }
    }
}

Describe 'Get-MtAnssiAdNamingContextHead' {
    It 'returns the domain, configuration and schema contexts, then the DNS partitions held' {
        $rootDse = Get-RootDseFixture -NamingContext @(
            'DC=DomainDnsZones,DC=child,DC=contoso,DC=com', 'DC=ForestDnsZones,DC=contoso,DC=com')

        $head = Get-Head -RootDse $rootDse

        $head.Domain | Should -BeExactly 'DC=child,DC=contoso,DC=com'
        $head.Configuration | Should -BeExactly 'CN=Configuration,DC=contoso,DC=com'
        $head.Schema | Should -BeExactly 'CN=Schema,CN=Configuration,DC=contoso,DC=com'
        @($head.NotHeld).Count | Should -Be 0
        $head.Held | Should -Be @(
            'DC=child,DC=contoso,DC=com', 'CN=Configuration,DC=contoso,DC=com',
            'CN=Schema,CN=Configuration,DC=contoso,DC=com',
            'DC=DomainDnsZones,DC=child,DC=contoso,DC=com', 'DC=ForestDnsZones,DC=contoso,DC=com')
    }

    It 'names a DNS partition the domain controller does not hold' {
        $rootDse = Get-RootDseFixture -NamingContext @('DC=ForestDnsZones,DC=contoso,DC=com')

        $head = Get-Head -RootDse $rootDse

        @($head.Held).Count | Should -Be 4
        @($head.NotHeld) | Should -Be @('DC=DomainDnsZones,DC=child,DC=contoso,DC=com')
    }

    It 'names both DNS partitions when namingContexts was not read' {
        $rootDse = Get-RootDseFixture
        $rootDse.NamingContexts = $null

        @((Get-Head -RootDse $rootDse).NotHeld).Count | Should -Be 2
    }

    It 'names the forest DNS partition without a suffix when the forest root is not named' {
        $rootDse = Get-RootDseFixture
        $rootDse.RootDomainNamingContext = $null

        @((Get-Head -RootDse $rootDse).NotHeld)[1] | Should -BeExactly 'DC=ForestDnsZones'
    }

    It 'throws when the RootDSE does not name the <Name> naming context' -ForEach @(
        @{ Name = 'domain'; Property = 'DefaultNamingContext' }
        @{ Name = 'configuration'; Property = 'ConfigurationNamingContext' }
        @{ Name = 'schema'; Property = 'SchemaNamingContext' }
    ) {
        $rootDse = Get-RootDseFixture
        $rootDse.$Property = ''

        { Get-Head -RootDse $rootDse } | Should -Throw '*does not name*'
    }

    It 'throws without a RootDSE' {
        { Get-Head -RootDse $null } | Should -Throw '*does not name*'
    }
}
