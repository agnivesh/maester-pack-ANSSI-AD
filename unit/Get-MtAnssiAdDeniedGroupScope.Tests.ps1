BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Scope {
        param(
            [object] $Sid = [PSCustomObject]@{ Value = 'S-1-5-21-1-2-3' },
            [string] $Default = 'DC=contoso,DC=com',
            [string] $Root = 'DC=contoso,DC=com'
        )
        $state = [PSCustomObject]@{
            Domain  = [PSCustomObject]@{ DomainSID = $Sid }
            RootDSE = [PSCustomObject]@{
                DefaultNamingContext = $Default; RootDomainNamingContext = $Root
            }
        }
        InModuleScope Maester -Parameters @{ State = $state } {
            param($State)
            Get-MtAnssiAdDeniedGroupScope -State $State
        }
    }
}

Describe 'Get-MtAnssiAdDeniedGroupScope' {
    It 'finds the forest root domain, with no note' {
        $scope = Get-Scope -Root 'dc=CONTOSO,dc=com'

        $scope.Reason | Should -BeNullOrEmpty
        $scope.DomainSid | Should -BeExactly 'S-1-5-21-1-2-3'
        $scope.IsForestRoot | Should -Be $true
        $scope.Note | Should -BeExactly ''
    }

    It 'says that Schema Admins and Enterprise Admins are not checked in a child domain' {
        $scope = Get-Scope -Default 'DC=child,DC=contoso,DC=com'

        $scope.IsForestRoot | Should -Be $false
        $scope.Note | Should -BeLike ('Schema Admins (518) and Enterprise Admins (519) belong to ' +
            'the forest root domain and were not checked. ')
    }

    It 'gives a reason when <Name>' -ForEach @(
        @{ Name = 'the domain SID is missing'; Sid = $null; Root = 'DC=x'
            Like = '*SID of the domain*' }
        @{ Name = 'the domain SID is not one'; Sid = 'S-1-5-32'; Root = 'DC=x'
            Like = '*SID of the domain*' }
        @{ Name = 'the forest root is unknown'; Sid = 'S-1-5-21-1-2-3'; Root = ''
            Like = '*forest root*' }
    ) {
        $scope = Get-Scope -Sid $Sid -Root $Root

        $scope.Reason | Should -BeLike $Like
    }

    It 'gives a reason when <Name> was not returned' -ForEach @(
        @{ Name = 'Domain'; State = [PSCustomObject]@{ Domain = $null; RootDSE = @{} } }
        @{ Name = 'RootDSE'; State = [PSCustomObject]@{ Domain = @{}; RootDSE = $null } }
        @{ Name = 'Domain'; State = $null }
    ) {
        $scope = InModuleScope Maester -Parameters @{ State = $State } {
            param($State)
            Get-MtAnssiAdDeniedGroupScope -State $State
        }

        $scope.Reason | Should -BeLike "*$Name*not returned*"
    }
}
