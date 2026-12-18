BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function ConvertFrom-Time {
        param([AllowNull()] [string] $Text)
        InModuleScope Maester -Parameters @{ Text = $Text } {
            ConvertFrom-MtAnssiAdGeneralizedTime -Text $Text
        }
    }
}

Describe 'ConvertFrom-MtAnssiAdGeneralizedTime' {
    It 'reads <Text> as a UTC time' -ForEach @(
        @{ Text = '20261218123456.0Z' }
        @{ Text = '20261218123456Z' }
        @{ Text = '20261218123456.000Z' }
    ) {
        $time = ConvertFrom-Time -Text $Text

        $time | Should -Be ([datetime]::new(2026, 12, 18, 12, 34, 56, [DateTimeKind]::Utc))
        $time.Kind | Should -Be 'Utc'
    }

    It 'returns nothing for <Text>' -ForEach @(
        @{ Text = $null }
        @{ Text = '' }
        @{ Text = 'yesterday' }
        @{ Text = '2026121812' }
        @{ Text = '20261318123456.0Z' }
        @{ Text = '20261218123456' }
        @{ Text = '20261218123456.0+0200' }
    ) {
        ConvertFrom-Time -Text $Text | Should -BeNullOrEmpty
    }
}
