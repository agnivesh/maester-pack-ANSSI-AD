BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function ConvertFrom-Value {
        param([AllowNull()] [object] $Value)
        InModuleScope Maester -Parameters @{ Value = $Value } {
            param($Value)
            ConvertFrom-MtAnssiAdSidValue -Value $Value
        }
    }
}

Describe 'ConvertFrom-MtAnssiAdSidValue' {
    It 'reads <Name>' -ForEach @(
        @{ Name = 'an object with a Value'; Kind = 'value'; Expected = 'S-1-5-21-1-2-3' }
        @{ Name = 'text'; Kind = 'text'; Expected = 'S-1-5-32-544' }
        @{ Name = 'raw bytes'; Kind = 'bytes'; Expected = 'S-1-5-7' }
    ) {
        $value = $null
        switch ($Kind) {
            'value' { $value = [PSCustomObject]@{ Value = 'S-1-5-21-1-2-3' } }
            'text' { $value = 'S-1-5-32-544' }
            'bytes' { $value = [byte[]](1, 1, 0, 0, 0, 0, 0, 5, 7, 0, 0, 0) }
        }

        ConvertFrom-Value -Value $value | Should -BeExactly $Expected
    }

    It 'returns nothing for <Name>' -ForEach @(
        @{ Name = 'no value'; Kind = 'null' }
        @{ Name = 'bytes that are not a SID'; Kind = 'badbytes' }
        @{ Name = 'an object whose Value is empty'; Kind = 'empty' }
    ) {
        $value = $null
        switch ($Kind) {
            'badbytes' { $value = [byte[]](9, 9) }
            'empty' { $value = [PSCustomObject]@{ Value = $null } }
        }

        ConvertFrom-Value -Value $value | Should -BeNullOrEmpty
    }
}
