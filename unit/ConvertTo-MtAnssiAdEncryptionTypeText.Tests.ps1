BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Text {
        param([AllowNull()] [object] $Value)
        InModuleScope Maester -Parameters @{ Value = $Value } {
            param($Value)
            ConvertTo-MtAnssiAdEncryptionTypeText -Value $Value
        }
    }
}

Describe 'ConvertTo-MtAnssiAdEncryptionTypeText' {
    It 'describes <Value>' -ForEach @(
        @{ Value = 1; Expected = 'DES-CBC-CRC (0x1)' }
        @{ Value = 2; Expected = 'DES-CBC-MD5 (0x2)' }
        @{ Value = 4; Expected = 'RC4 (0x4)' }
        @{ Value = 8; Expected = 'AES128 (0x8)' }
        @{ Value = 16; Expected = 'AES256 (0x10)' }
        @{ Value = 24; Expected = 'AES128, AES256 (0x18)' }
        @{ Value = 28; Expected = 'RC4, AES128, AES256 (0x1C)' }
        @{ Value = 36; Expected = 'RC4, AES session keys (0x24)' }
        @{ Value = 31; Expected = 'DES-CBC-CRC, DES-CBC-MD5, RC4, AES128, AES256 (0x1F)' }
        @{ Value = 56; Expected = 'AES128, AES256, AES session keys (0x38)' }
        @{ Value = 192; Expected = 'AES128-SHA256, AES256-SHA384 (0xC0)' }
        @{ Value = 65564; Expected = 'RC4, AES128, AES256, FAST supported (0x1001C)' }
        @{
            Value    = 983064
            Expected = 'AES128, AES256, FAST supported, compound identity supported, ' +
            'claims supported, resource SID compression disabled (0xF0018)'
        }
    ) {
        Get-Text -Value $Value | Should -BeExactly $Expected
    }

    It 'says not set for <Label>' -ForEach @(
        @{ Label = 'null'; Value = $null }
        @{ Label = 'zero'; Value = 0 }
        @{ Label = 'zero as text'; Value = '0' }
        @{ Label = 'empty text'; Value = '' }
    ) {
        Get-Text -Value $Value | Should -BeExactly 'Not set'
    }

    It 'gives back text that is not a number' {
        Get-Text -Value 'abc' | Should -BeExactly 'Not a number: abc'
    }

    It 'reads a value given as text' {
        Get-Text -Value '28' | Should -BeExactly 'RC4, AES128, AES256 (0x1C)'
    }

    It 'mentions bits it does not know' {
        Get-Text -Value 260 | Should -BeExactly 'RC4, other bits (0x104)'
    }

    It 'reads a value with the highest bit set, stored as a negative number' {
        Get-Text -Value '-2147483620' |
            Should -BeExactly 'RC4, AES128, AES256, other bits (0x8000001C)'
    }
}
