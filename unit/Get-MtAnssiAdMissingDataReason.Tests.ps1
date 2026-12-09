BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
}

Describe 'Get-MtAnssiAdMissingDataReason' {
    It 'returns nothing when every collection is present' {
        $reason = InModuleScope Maester {
            $state = [PSCustomObject]@{ Users = @(1); Computers = @() }
            Get-MtAnssiAdMissingDataReason -State $state -Name 'Users', 'Computers'
        }

        $reason | Should -Be $null
    }

    It 'treats an empty collection as read, not as missing' {
        $reason = InModuleScope Maester {
            Get-MtAnssiAdMissingDataReason -State ([PSCustomObject]@{ Trusts = @() }) -Name 'Trusts'
        }

        $reason | Should -Be $null
    }

    It 'names every collection when the whole state is null' {
        $reason = InModuleScope Maester {
            Get-MtAnssiAdMissingDataReason -State $null -Name 'Users', 'Groups'
        }

        $reason | Should -Be (
            'The directory data could not be read: Users, Groups not returned by the domain ' +
            'controller.')
    }

    It 'names a collection that is null' {
        $reason = InModuleScope Maester {
            Get-MtAnssiAdMissingDataReason -State ([PSCustomObject]@{ Users = $null }) -Name 'Users'
        }

        $reason | Should -Match 'Users'
    }

    It 'names a collection that is not a property of the state' {
        $reason = InModuleScope Maester {
            Get-MtAnssiAdMissingDataReason -State ([PSCustomObject]@{ Users = @() }) -Name 'Groups'
        }

        $reason | Should -Match 'Groups'
    }

    It 'names every missing collection and none of the present ones' {
        $reason = InModuleScope Maester {
            $state = [PSCustomObject]@{ Users = @(); Computers = $null; Groups = $null }
            Get-MtAnssiAdMissingDataReason -State $state -Name 'Users', 'Computers', 'Groups'
        }

        $reason | Should -Match 'Computers'
        $reason | Should -Match 'Groups'
        $reason | Should -Not -Match 'Users'
    }

    It 'says the read failed rather than that nothing exists' {
        $reason = InModuleScope Maester {
            Get-MtAnssiAdMissingDataReason -State ([PSCustomObject]@{ Users = $null }) -Name 'Users'
        }

        $reason | Should -Match 'could not be read'
    }
}
