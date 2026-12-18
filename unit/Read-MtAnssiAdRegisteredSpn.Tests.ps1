BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:evidence = [PSCustomObject]@{
        ResolvedServer = 'dc1.contoso.com'; TlsMode = 'Ldaps'
        SkipCertificateCheck = $false; DefaultNamingContext = 'DC=contoso,DC=com'
    }

    function Read-Registered {
        param([string[]] $Name)
        InModuleScope Maester -Parameters @{ Name = $Name; Evidence = $script:evidence } {
            param($Name, $Evidence)
            Read-MtAnssiAdRegisteredSpn -Evidence $Evidence -Name $Name
        }
    }
}

Describe 'Read-MtAnssiAdRegisteredSpn' {
    BeforeEach {
        $script:filters = [System.Collections.Generic.List[string]]::new()
    }

    It 'returns the SPN values of the matching accounts in lower case, from one search' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith {
            $script:filters.Add($Filter)
            [PSCustomObject]@{
                DistinguishedName = 'CN=A,DC=contoso,DC=com'
                Attribute         = @{ servicePrincipalName = @('HOST/A.contoso.com', 'cifs/A') }
            }
        }

        $held = Read-Registered -Name 'host/a.contoso.com', 'cifs/b.contoso.com'

        $held.ContainsKey('host/a.contoso.com') | Should -BeTrue
        $held.ContainsKey('cifs/a') | Should -BeTrue
        $script:filters.Count | Should -Be 1
        $script:filters[0] | Should -Be (
            '(|(servicePrincipalName=cifs/b.contoso.com)(servicePrincipalName=host/a.contoso.com))')
    }

    It 'escapes characters that change a filter' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { $script:filters.Add($Filter) }

        $null = Read-Registered -Name 'cifs/a*)(objectClass=*'

        $script:filters[0] | Should -Not -Match 'a\*\)'
        $script:filters[0] | Should -Match 'a\\2a\\29\\28objectClass=\\2a'
    }

    It 'splits many names over several searches' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { $script:filters.Add($Filter) }

        $null = Read-Registered -Name (1..60 | ForEach-Object { "cifs/h$_.contoso.com" })

        $script:filters.Count | Should -Be 3
    }

    It 'does not search for no name' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'no search expected' }

        (Read-Registered -Name @()).Count | Should -Be 0
    }

    It 'throws when a search fails, so that nothing is taken for unregistered' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'the search failed' }

        { Read-Registered -Name 'cifs/a' } | Should -Throw '*the search failed*'
    }
}
