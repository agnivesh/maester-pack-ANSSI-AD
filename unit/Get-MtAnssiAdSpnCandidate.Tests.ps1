BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Candidate {
        param([string] $Spn, [hashtable] $Mapping = @{ cifs = 'host'; http = 'host' })
        InModuleScope Maester -Parameters @{ Spn = $Spn; Mapping = $Mapping } {
            param($Spn, $Mapping)
            Get-MtAnssiAdSpnCandidate -ServicePrincipalName $Spn -Mapping $Mapping
        }
    }
}

Describe 'Get-MtAnssiAdSpnCandidate' {
    It 'names the SPN itself and the HOST name of a mapped class, in lower case' {
        $names = Get-Candidate -Spn 'CIFS/App1.Contoso.com'

        $names | Should -Be @('cifs/app1.contoso.com', 'host/app1.contoso.com')
    }

    It 'adds the HOST name with and without the port' {
        $names = Get-Candidate -Spn 'http/app1.contoso.com:8080'

        $names | Should -Be @(
            'http/app1.contoso.com:8080', 'host/app1.contoso.com:8080', 'host/app1.contoso.com')
    }

    It 'names only the SPN itself for a class without an alias' {
        Get-Candidate -Spn 'MSSQLSvc/db1.contoso.com:1433' |
            Should -Be @('mssqlsvc/db1.contoso.com:1433')
    }

    It 'drops the trailing dot of the host' {
        Get-Candidate -Spn 'cifs/app1.contoso.com.' | Should -Contain 'host/app1.contoso.com'
    }

    It 'names the SPN without the trailing dot too, also for a class without an alias' {
        $names = Get-Candidate -Spn 'MSSQLSvc/sql.contoso.com.:1433'

        $names | Should -Be @('mssqlsvc/sql.contoso.com.:1433', 'mssqlsvc/sql.contoso.com:1433')
    }

    It 'returns nothing for a value that is not a service principal name' {
        @(Get-Candidate -Spn 'app1').Count | Should -Be 0
    }
}
