BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Test-Default {
        param([string] $Class, [string] $Path)
        $finding = [PSCustomObject]@{ Class = $Class; Target = 'user'; Path = $Path }
        InModuleScope Maester -Parameters @{ Finding = $finding } {
            param($Finding)
            Test-MtAnssiAdSchemaDefaultClass -Finding $Finding
        }
    }
}

Describe 'Test-MtAnssiAdSchemaDefaultClass' {
    It 'is true for the group managed service account class directly below computer' {
        Test-Default 'msDS-GroupManagedServiceAccount' (
            'computer > msDS-GroupManagedServiceAccount') | Should -BeTrue
    }

    It 'is true when the path goes on below the class' {
        Test-Default 'msDS-GroupManagedServiceAccount' (
            'computer > msDS-GroupManagedServiceAccount > x > computer') | Should -BeTrue
    }

    It 'is true for the class below its own objects' {
        Test-Default 'msDS-GroupManagedServiceAccount' (
            'msDS-GroupManagedServiceAccount > msDS-GroupManagedServiceAccount') |
            Should -BeTrue
    }

    It 'compares the name without regard to case' {
        Test-Default 'MSDS-GroupManagedServiceAccount' (
            'computer > MSDS-GroupManagedServiceAccount') | Should -BeTrue
    }

    It 'is false for another class' {
        Test-Default 'ms-Exch-Storage-Group' 'computer > ms-Exch-Storage-Group' |
            Should -BeFalse
    }

    It 'is false for the class when it is not directly below computer' {
        Test-Default 'msDS-GroupManagedServiceAccount' (
            'msDS-ManagedServiceAccount > msDS-GroupManagedServiceAccount') | Should -BeFalse
    }

    It 'is false for a class whose name only starts like the default class' {
        Test-Default 'msDS-GroupManagedServiceAccount2' (
            'computer > msDS-GroupManagedServiceAccount2') | Should -BeFalse
    }
}
