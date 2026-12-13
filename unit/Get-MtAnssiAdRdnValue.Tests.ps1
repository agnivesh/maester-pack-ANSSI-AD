BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Rdn {
        param([string] $Dn)
        InModuleScope Maester -Parameters @{ Dn = $Dn } {
            param($Dn)
            Get-MtAnssiAdRdnValue -DistinguishedName $Dn
        }
    }
}

Describe 'Get-MtAnssiAdRdnValue' {
    It 'decodes <Label>' -ForEach @(
        @{ Label = 'an escaped comma'; Dn = 'CN=Doe\, John,OU=x'; Expected = 'Doe, John' }
        @{ Label = 'a hexadecimal escape'; Dn = 'CN=a\2Cb,OU=x'; Expected = 'a,b' }
        @{ Label = 'two bytes of one character'; Dn = 'CN=Jos\C3\A9,OU=x'
            Expected = 'Jos' + [char]0xE9 }
        @{ Label = 'three bytes of one character'; Dn = 'CN=\e2\82\ac 5,OU=x'
            Expected = [char]0x20AC + ' 5' }
        @{ Label = 'a character that is not escaped'; Dn = "CN=Jos$([char]0xE9),OU=x"
            Expected = 'Jos' + [char]0xE9 }
        @{ Label = 'an escaped backslash before hexadecimal digits'; Dn = 'CN=a\\C3,OU=x'
            Expected = 'a\C3' }
        @{ Label = 'a byte that is not UTF-8'; Dn = 'CN=a\C3b,OU=x'
            Expected = 'a' + [char]0xFFFD + 'b' }
    ) {
        Get-Rdn -Dn $Dn | Should -BeExactly $Expected
    }
}
