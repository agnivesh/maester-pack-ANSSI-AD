BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Reason {
        param([AllowNull()] [object] $Domain)
        InModuleScope Maester -Parameters @{ Domain = $Domain } {
            param($Domain)
            Get-MtAnssiAdForestRootReason -Domain $Domain
        }
    }
}

Describe 'Get-MtAnssiAdForestRootReason' {
    It 'returns nothing for the forest root domain' {
        $domain = [PSCustomObject]@{ DnsRoot = 'contoso.com'; Forest = 'contoso.com' }

        Get-Reason -Domain $domain | Should -Be $null
    }

    It 'compares the names without regard to case' {
        $domain = [PSCustomObject]@{ DnsRoot = 'CONTOSO.com'; Forest = 'contoso.COM' }

        Get-Reason -Domain $domain | Should -Be $null
    }

    It 'names the scanned domain and the forest root for a child domain' {
        $domain = [PSCustomObject]@{ DnsRoot = 'child.contoso.com'; Forest = 'contoso.com' }

        $reason = Get-Reason -Domain $domain

        $reason | Should -Match 'child\.contoso\.com'
        $reason | Should -Match 'forest root domain contoso\.com'
    }

    It 'says the forest root is unknown when <Label>' -ForEach @(
        @{ Label = 'the domain object is missing'; Domain = $null }
        @{ Label = 'its name was not read'; Domain = [PSCustomObject]@{ Forest = 'contoso.com' } }
        @{
            Label  = 'the forest name was not read'
            Domain = [PSCustomObject]@{ DnsRoot = 'contoso.com'; Forest = '' }
        }
    ) {
        Get-Reason -Domain $Domain | Should -Match 'cannot tell whether .* forest root'
    }
}
