BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Convert-Flag {
        param([AllowNull()] [object] $Value)
        InModuleScope Maester -Parameters @{ Value = $Value } {
            ConvertTo-MtAnssiAdUserAccountControl -Value $Value
        }
    }
}

Describe 'ConvertTo-MtAnssiAdUserAccountControl' {
    It 'returns <Expected> for <Value>' -ForEach @(
        @{ Value = 532480; Expected = 532480 }
        @{ Value = 83890176; Expected = 83890176 }
        @{ Value = '4096'; Expected = 4096 }
        @{ Value = [long]0x82000; Expected = 0x82000 }
    ) {
        $result = Convert-Flag -Value $Value

        $result | Should -Be $Expected
        $result | Should -BeOfType [int]
    }

    It 'returns nothing for the value <Label>, which means it was not read' -ForEach @(
        @{ Label = 'null'; Value = $null }
        @{ Label = 'zero'; Value = 0 }
        @{ Label = 'zero as text'; Value = '0' }
        @{ Label = 'empty text'; Value = '' }
        @{ Label = 'text that is not a number'; Value = 'x' }
        @{ Label = 'a negative number'; Value = -1 }
        @{ Label = 'several values'; Value = @(4096, 8192) }
    ) {
        Convert-Flag -Value $Value | Should -Be $null
    }
}
