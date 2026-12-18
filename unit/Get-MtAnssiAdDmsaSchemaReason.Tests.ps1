BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Reason {
        param([string] $Status, [int] $Hidden = 0)
        InModuleScope Maester -Parameters @{ Status = $Status; Hidden = $Hidden } {
            param($Status, $Hidden)
            Get-MtAnssiAdDmsaSchemaReason -Status $Status -Hidden $Hidden
        }
    }
}

Describe 'Get-MtAnssiAdDmsaSchemaReason' {
    It 'does not settle Absent while an object of the schema hides its class' {
        Get-Reason -Status 'Absent' -Hidden 2 | Should -Match '^2 objects of the schema hide'
    }

    It 'does not settle Unknown' {
        Get-Reason -Status 'Unknown' | Should -Match 'superclass'
    }

    It 'has nothing to say for Absent with no hidden object, or for Found' {
        Get-Reason -Status 'Absent' | Should -Be ''
        Get-Reason -Status 'Found' -Hidden 3 | Should -Be ''
    }
}
