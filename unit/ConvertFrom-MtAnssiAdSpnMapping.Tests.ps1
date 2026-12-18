BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function ConvertFrom-Mapping {
        param([AllowNull()] [string[]] $Value)
        InModuleScope Maester -Parameters @{ Value = $Value } {
            param($Value)
            ConvertFrom-MtAnssiAdSpnMapping -Value $Value
        }
    }
}

Describe 'ConvertFrom-MtAnssiAdSpnMapping' {
    It 'maps each service class to its alias, in lower case' {
        $map = ConvertFrom-Mapping -Value 'host=Alerter,CIFS,http'

        $map['cifs'] | Should -Be 'host'
        $map['alerter'] | Should -Be 'host'
        $map['http'] | Should -Be 'host'
        $map.ContainsKey('host') | Should -BeFalse
    }

    It 'reads several values and several aliases' {
        $map = ConvertFrom-Mapping -Value 'host=cifs', 'other=a, b'

        $map['cifs'] | Should -Be 'host'
        $map['a'] | Should -Be 'other'
        $map['b'] | Should -Be 'other'
    }

    It 'ignores a value without an equals sign or without classes' {
        $map = ConvertFrom-Mapping -Value 'nonsense', 'host=', '=cifs'

        $map.Count | Should -Be 0
    }

    It 'returns an empty table for no value' {
        (ConvertFrom-Mapping -Value $null).Count | Should -Be 0
    }
}
