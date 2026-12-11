BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
}

Describe 'Test-MtAnssiAdCertificateValue' {
    It 'is <Expected> for <Name>' -ForEach @(
        @{ Name = 'the one zero byte of an empty store'; Kind = 'zero'; Expected = $false }
        @{ Name = 'no byte'; Kind = 'empty'; Expected = $false }
        @{ Name = 'no value'; Kind = 'null'; Expected = $false }
        @{ Name = 'two bytes'; Kind = 'two'; Expected = $true }
    ) {
        $value = $null
        switch ($Kind) {
            'zero' { $value = [byte[]](0) }
            'empty' { $value = [byte[]]@() }
            'two' { $value = [byte[]](0x30, 0) }
        }

        $result = InModuleScope Maester -Parameters @{ Value = $value } {
            param($Value)
            Test-MtAnssiAdCertificateValue -Value $Value
        }

        $result | Should -Be $Expected
    }
}
