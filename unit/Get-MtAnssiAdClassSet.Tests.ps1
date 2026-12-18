BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Set {
        param([AllowNull()] [string[]] $Name)
        InModuleScope Maester -Parameters @{ Name = $Name } {
            param($Name)
            Get-MtAnssiAdClassSet -Name $Name
        }
    }
}

Describe 'Get-MtAnssiAdClassSet' {
    It 'builds a set that ignores case' {
        $set = Get-Set -Name 'container', 'organizationalunit'

        $set.Contains('OrganizationalUnit') | Should -BeTrue
        $set.Contains('user') | Should -BeFalse
    }

    It 'returns $null exactly for no name or only empty names' {
        Get-Set -Name $null | Should -Be $null
        Get-Set -Name @() | Should -Be $null
        Get-Set -Name '' | Should -Be $null
    }
}
