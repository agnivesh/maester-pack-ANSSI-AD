BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Scope {
        param(
            [string[]] $NamingContext = @(
                'DC=child,DC=contoso,DC=com', 'DC=DomainDnsZones,DC=child,DC=contoso,DC=com',
                'DC=ForestDnsZones,DC=contoso,DC=com'),
            [string] $DnsRoot = 'child.contoso.com'
        )
        $state = [PSCustomObject]@{
            Domain  = [PSCustomObject]@{ DnsRoot = $DnsRoot; Forest = 'contoso.com' }
            RootDSE = [PSCustomObject]@{
                DefaultNamingContext    = 'DC=child,DC=contoso,DC=com'
                RootDomainNamingContext = 'DC=contoso,DC=com'
                NamingContexts          = $NamingContext
            }
        }
        InModuleScope Maester -Parameters @{ State = $state } {
            param($State)
            Get-MtAnssiAdDnsZoneScope -State $State
        }
    }
}

Describe 'Get-MtAnssiAdDnsZoneScope' {
    It 'searches the System container and both DNS partitions when the controller holds them' {
        $scope = Get-Scope

        $scope.Reason | Should -BeNullOrEmpty
        $scope.SearchBase | Should -Be @('CN=System,DC=child,DC=contoso,DC=com',
            'DC=DomainDnsZones,DC=child,DC=contoso,DC=com', 'DC=ForestDnsZones,DC=contoso,DC=com')
        @($scope.Unhosted).Count | Should -Be 0
        $scope.DnsRoot | Should -BeExactly 'child.contoso.com'
    }

    It 'names a DNS partition the controller does not hold, and does not search it' {
        $scope = Get-Scope -NamingContext 'dc=domaindnszones,DC=child,DC=contoso,DC=com'

        $scope.SearchBase | Should -Be @('CN=System,DC=child,DC=contoso,DC=com',
            'dc=domaindnszones,DC=child,DC=contoso,DC=com')
        $scope.Unhosted | Should -Be @('DC=ForestDnsZones,DC=contoso,DC=com')
    }

    It 'gives a reason when <Name>' -ForEach @(
        @{ Name = 'the domain was not returned'; Kind = 'noDomain'; Like = '*Domain*not returned*' }
        @{ Name = 'the RootDSE was not returned'; Kind = 'noRoot'; Like = '*RootDSE*not returned*' }
        @{ Name = 'the DNS name of the domain was not read'; Kind = 'noName'; Like = '*DNS name*' }
    ) {
        $state = switch ($Kind) {
            'noDomain' { [PSCustomObject]@{ Domain = $null; RootDSE = @{} } }
            'noRoot' { [PSCustomObject]@{ Domain = @{}; RootDSE = $null } }
            'noName' {
                [PSCustomObject]@{
                    Domain  = [PSCustomObject]@{ DnsRoot = ''; Forest = 'contoso.com' }
                    RootDSE = [PSCustomObject]@{ DefaultNamingContext = 'DC=x' }
                }
            }
        }

        $scope = InModuleScope Maester -Parameters @{ State = $state } {
            param($State)
            Get-MtAnssiAdDnsZoneScope -State $State
        }

        $scope.Reason | Should -BeLike $Like
    }
}
