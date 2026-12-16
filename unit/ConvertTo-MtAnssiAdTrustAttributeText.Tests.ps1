BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Text {
        param([AllowNull()] [object] $Value)
        InModuleScope Maester -Parameters @{ Value = $Value } {
            param($Value)
            ConvertTo-MtAnssiAdTrustAttributeText -Value $Value
        }
    }
}

Describe 'ConvertTo-MtAnssiAdTrustAttributeText' {
    It 'describes <Value>' -ForEach @(
        @{ Value = 0x1; Expected = 'NON_TRANSITIVE (0x1)' }
        @{ Value = 0x2; Expected = 'UPLEVEL_ONLY (0x2)' }
        @{ Value = 0x4; Expected = 'QUARANTINED_DOMAIN (0x4)' }
        @{ Value = 0x8; Expected = 'FOREST_TRANSITIVE (0x8)' }
        @{ Value = 0x10; Expected = 'CROSS_ORGANIZATION (0x10)' }
        @{ Value = 0x20; Expected = 'WITHIN_FOREST (0x20)' }
        @{ Value = 0x40; Expected = 'TREAT_AS_EXTERNAL (0x40)' }
        @{ Value = 0x80; Expected = 'USES_RC4_ENCRYPTION (0x80)' }
        @{ Value = 0x200; Expected = 'CROSS_ORGANIZATION_NO_TGT_DELEGATION (0x200)' }
        @{ Value = 0x400; Expected = 'PIM_TRUST (0x400)' }
        @{ Value = 0x800; Expected = 'CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION (0x800)' }
        @{ Value = 0x1000; Expected = 'DISABLE_AUTH_TARGET_VALIDATION (0x1000)' }
        @{ Value = 0x48; Expected = 'FOREST_TRANSITIVE, TREAT_AS_EXTERNAL (0x48)' }
        @{
            Value    = 0x2D0
            Expected = 'CROSS_ORGANIZATION, TREAT_AS_EXTERNAL, USES_RC4_ENCRYPTION, ' +
            'CROSS_ORGANIZATION_NO_TGT_DELEGATION (0x2D0)'
        }
        @{ Value = 0x818; Expected = 'FOREST_TRANSITIVE, CROSS_ORGANIZATION, ' +
            'CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION (0x818)' }
    ) {
        Get-Text -Value $Value | Should -BeExactly $Expected
    }

    It 'returns None (0x0) for zero' -ForEach @(
        @{ Value = 0 }
        @{ Value = '0' }
    ) {
        Get-Text -Value $Value | Should -BeExactly 'None (0x0)'
    }

    It 'says not set for <Label>' -ForEach @(
        @{ Label = 'null'; Value = $null }
        @{ Label = 'empty text'; Value = '' }
    ) {
        Get-Text -Value $Value | Should -BeExactly 'Not set'
    }

    It 'gives back text that is not a number' {
        Get-Text -Value 'abc' | Should -BeExactly 'Not a number: abc'
    }

    It 'reads a value given as text' {
        Get-Text -Value '72' | Should -BeExactly 'FOREST_TRANSITIVE, TREAT_AS_EXTERNAL (0x48)'
    }

    It 'mentions bits it does not know' {
        Get-Text -Value 0x104 | Should -BeExactly 'QUARANTINED_DOMAIN, other bits (0x104)'
    }

    It 'handles a value with only unknown bits' {
        Get-Text -Value 0x100 | Should -BeExactly 'other bits (0x100)'
    }
}
