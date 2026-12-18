BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-ClassRow {
        param([string] $Name, [string] $Sub = 'top', [string[]] $System = @())
        [PSCustomObject]@{
            DistinguishedName = "CN=$Name,CN=Schema,CN=Configuration,DC=x"
            Attribute         = @{
                lDAPDisplayName = @($Name); subClassOf = @($Sub); possSuperiors = @()
                systemPossSuperiors = $System; objectClassCategory = @('1')
            }
        }
    }

    # Is the class the default, in a schema where the class has the given own superiors and
    # derives from the given class.
    function Test-Default {
        param([string] $Class = 'msDS-GroupManagedServiceAccount', [string[]] $System,
            [string] $Sub = 'computer', [string[]] $Extra = @())
        $row = @(
            Get-ClassRow -Name 'top' -Sub 'top'
            Get-ClassRow -Name 'computer' -Sub 'top' -System $Extra
            Get-ClassRow -Name 'x' -Sub 'top'
            Get-ClassRow -Name $Class -Sub $Sub -System $System
        )
        InModuleScope Maester -Parameters @{ Row = $row; Class = $Class } {
            param($Row, $Class)
            $model = ConvertTo-MtAnssiAdSchemaClassModel -SchemaClass $Row
            $finding = [PSCustomObject]@{ Class = $Class; Target = $Class; Path = 'p' }
            Test-MtAnssiAdSchemaDefaultClass -Model $model -Finding $finding
        }
    }
}

Describe 'Test-MtAnssiAdSchemaDefaultClass' {
    It 'is true for the group managed service account class with computer as superior' {
        Test-Default -System 'container', 'computer' | Should -BeTrue
    }

    It 'is true whatever the case of the name' {
        Test-Default -Class 'MSDS-groupmanagedserviceaccount' -System 'computer' |
            Should -BeTrue
    }

    It 'is true when computer is a superior that the class inherits' {
        Test-Default -System 'container' -Extra 'computer' | Should -BeTrue
    }

    It 'is false when computer is no possible superior of the class' {
        Test-Default -System 'container', 'organizationalUnit' | Should -BeFalse
    }

    It 'is false for another class' {
        Test-Default -Class 'ms-Exch-Storage-Group' -System 'computer' | Should -BeFalse
    }

    It 'is false for a class whose name only starts like the default class' {
        Test-Default -Class 'msDS-GroupManagedServiceAccount2' -System 'computer' |
            Should -BeFalse
    }
}
