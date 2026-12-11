BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
}

Describe 'ConvertTo-MtAnssiAdLdapFilterValue' {
    It 'escapes <Name>' -ForEach @(
        @{ Name = 'nothing in a plain DN'; Value = 'CN=Admins,DC=contoso,DC=com'
            Expected = 'CN=Admins,DC=contoso,DC=com' }
        @{ Name = 'the backslash of an escaped comma'; Value = 'CN=Doe\, John,DC=x'
            Expected = 'CN=Doe\5c, John,DC=x' }
        @{ Name = 'parentheses'; Value = 'CN=Ops (EU),DC=x'; Expected = 'CN=Ops \28EU\29,DC=x' }
        @{ Name = 'an asterisk'; Value = 'CN=*,DC=x'; Expected = 'CN=\2a,DC=x' }
        @{ Name = 'a NUL character'; Value = "CN=a$([char]0)b"; Expected = 'CN=a\00b' }
        @{ Name = 'an attempt to widen the filter'; Value = '*)(objectClass=*'
            Expected = '\2a\29\28objectClass=\2a' }
        @{ Name = 'an empty value'; Value = ''; Expected = '' }
    ) {
        $result = InModuleScope Maester -Parameters @{ Value = $Value } {
            param($Value)
            ConvertTo-MtAnssiAdLdapFilterValue -Value $Value
        }

        $result | Should -BeExactly $Expected
    }

    It 'leaves non-ASCII letters as they are' {
        $value = "CN=G$([char]0x00E9)rard,DC=x"

        $result = InModuleScope Maester -Parameters @{ Value = $value } {
            param($Value)
            ConvertTo-MtAnssiAdLdapFilterValue -Value $Value
        }

        $result | Should -BeExactly $value
    }
}
