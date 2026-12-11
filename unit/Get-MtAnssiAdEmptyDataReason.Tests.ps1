BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Reason {
        param([object] $State, [string[]] $Name)
        InModuleScope Maester -Parameters @{ State = $State; Name = $Name } {
            Get-MtAnssiAdEmptyDataReason -State $State -Name $Name
        }
    }
}

Describe 'Get-MtAnssiAdEmptyDataReason' {
    It 'gives the missing-data reason naming every collection when the state is null' {
        Get-Reason -State $null -Name 'Users', 'Computers' | Should -Be (
            'The directory data could not be read: Users, Computers not returned by the domain ' +
            'controller.')
    }

    It 'returns nothing when every collection holds an object' {
        $state = [PSCustomObject]@{ Users = @([PSCustomObject]@{ Name = 'a' }); Computers = @(1) }

        Get-Reason -State $state -Name 'Users', 'Computers' | Should -Be $null
    }

    It 'names an empty collection and none of the others' {
        $state = [PSCustomObject]@{ Users = @(1); Computers = @() }

        $reason = Get-Reason -State $state -Name 'Users', 'Computers'

        $reason | Should -Match '^No Computers'
        $reason | Should -Not -Match 'Users'
        $reason | Should -Match 'read access'
    }

    It 'names every empty collection' {
        $state = [PSCustomObject]@{ Users = @(); Computers = @() }

        Get-Reason -State $state -Name 'Users', 'Computers' | Should -Match '^No Users, Computers'
    }

    It 'counts a collection that holds only null entries as empty' {
        $state = [PSCustomObject]@{ Users = @($null, $null) }

        Get-Reason -State $state -Name 'Users' | Should -Match '^No Users'
    }

    It 'gives the missing-data reason for a collection that was not returned' {
        $state = [PSCustomObject]@{ Users = $null; Computers = @() }

        $reason = Get-Reason -State $state -Name 'Users', 'Computers'

        $reason | Should -Match '^The directory data could not be read: Users not returned'
        $reason | Should -Not -Match 'Computers'
    }

    It 'accepts a single object that is not in an array' {
        $state = [PSCustomObject]@{ Domain = [PSCustomObject]@{ Name = 'contoso.com' } }

        Get-Reason -State $state -Name 'Domain' | Should -Be $null
    }
}
