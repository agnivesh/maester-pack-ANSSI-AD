BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:evidence = [PSCustomObject]@{ ResolvedServer = 'dc1.contoso.com' }

    function Search-ByDn {
        param([string[]] $Dn, [int] $BatchSize = 100)
        $parameters = @{ Evidence = $script:evidence; Dn = $Dn; BatchSize = $BatchSize }
        InModuleScope Maester -Parameters $parameters {
            param($Evidence, $Dn, $BatchSize)
            @(Search-MtAnssiAdLdapByDn -Evidence $Evidence -DistinguishedName $Dn `
                    -Attribute 'adminCount' -BinaryAttribute 'objectSid' -BatchSize $BatchSize)
        }
    }

    function Get-FilterValue {
        param([string] $Value)
        InModuleScope Maester -Parameters @{ Value = $Value } {
            param($Value)
            ConvertTo-MtAnssiAdLdapFilterValue -Value $Value
        }
    }
}

Describe 'ConvertTo-MtAnssiAdLdapFilterValue' {
    It 'escapes <Label>' -ForEach @(
        @{ Label = 'a backslash'; Value = 'CN=a\,b'; Expected = 'CN=a\5c,b' }
        @{ Label = 'an asterisk'; Value = 'CN=a*'; Expected = 'CN=a\2a' }
        @{ Label = 'parentheses'; Value = 'CN=a (b)'; Expected = 'CN=a \28b\29' }
        @{ Label = 'a NUL'; Value = "CN=a$([char]0)"; Expected = 'CN=a\00' }
        @{ Label = 'nothing else'; Value = 'CN=alice,DC=x'; Expected = 'CN=alice,DC=x' }
    ) {
        Get-FilterValue -Value $Value | Should -BeExactly $Expected
    }
}

Describe 'Search-MtAnssiAdLdapByDn' {
    BeforeEach {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith {
            [PSCustomObject]@{ DistinguishedName = 'CN=hit,DC=x'; Attribute = @{} }
        }
    }

    It 'searches the objects by distinguished name, escaped, with the attributes asked' {
        $null = Search-ByDn -Dn 'CN=a\,b,DC=x', 'CN=c*,DC=x'

        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly -ParameterFilter {
            $Filter -eq '(|(distinguishedName=CN=a\5c,b,DC=x)(distinguishedName=CN=c\2a,DC=x))' -and
            ($Attribute -join ',') -eq 'adminCount' -and
            ($BinaryAttribute -join ',') -eq 'objectSid'
        }
    }

    It 'sends one search per batch and returns every row' {
        $rows = Search-ByDn -Dn 'CN=1,DC=x', 'CN=2,DC=x', 'CN=3,DC=x' -BatchSize 2

        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 2 -Exactly
        $rows.Count | Should -Be 2
    }

    It 'sends no search for no name' {
        $rows = Search-ByDn -Dn @()

        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly
        $rows.Count | Should -Be 0
    }

    It 'throws when a search throws' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'Busy.' }

        { Search-ByDn -Dn 'CN=1,DC=x' } | Should -Throw '*Busy*'
    }
}
