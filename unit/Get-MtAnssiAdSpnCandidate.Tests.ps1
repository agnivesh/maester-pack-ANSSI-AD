BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Candidate {
        param([string] $Spn, [hashtable] $Mapping = @{ cifs = 'host'; http = 'host' },
            [switch] $Bare, [switch] $Dotted)
        InModuleScope Maester -Parameters @{
            Spn = $Spn; Mapping = $Mapping; Bare = $Bare; Dotted = $Dotted
        } {
            param($Spn, $Mapping, $Bare, $Dotted)
            Get-MtAnssiAdSpnCandidate -ServicePrincipalName $Spn -Mapping $Mapping `
                -Bare:$Bare -Dotted:$Dotted
        }
    }
}

Describe 'Get-MtAnssiAdSpnCandidate' {
    It 'names the SPN itself and the HOST name of a mapped class, in lower case' {
        $names = Get-Candidate -Spn 'CIFS/App1.Contoso.com'

        $names | Should -Be @('cifs/app1.contoso.com', 'host/app1.contoso.com')
    }

    It 'keeps the port in the HOST name, and does not add the name without it' {
        $names = Get-Candidate -Spn 'http/app1.contoso.com:8080'

        $names | Should -Be @('http/app1.contoso.com:8080', 'host/app1.contoso.com:8080')
    }

    It 'keeps the instance in the HOST name, and does not add the name without it' {
        $names = Get-Candidate -Spn 'cifs/app.contoso.com/instance'

        $names | Should -Be @('cifs/app.contoso.com/instance', 'host/app.contoso.com/instance')
    }

    It 'keeps the port and the instance together' {
        $names = Get-Candidate -Spn 'cifs/app.contoso.com:445/inst'

        $names | Should -Contain 'host/app.contoso.com:445/inst'
    }

    It 'gives the HOST name without the port and instance only when asked' -ForEach @(
        @{ Spn = 'http/app1.contoso.com:8080'; Expected = @('host/app1.contoso.com') }
        @{ Spn = 'cifs/app.contoso.com/instance'; Expected = @('host/app.contoso.com') }
        @{ Spn = 'cifs/app.contoso.com'; Expected = @() }
        @{ Spn = 'MSSQLSvc/db1.contoso.com:1433'; Expected = @() }
    ) {
        @(Get-Candidate -Spn $Spn -Bare) | Should -Be $Expected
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

    It 'keeps the exact name when the host is empty, as for an IPv6 address' {
        Get-Candidate -Spn 'cifs/::1' | Should -Contain 'cifs/::1'
    }

    It 'returns nothing without a slash' {
        @(Get-Candidate -Spn 'app1').Count | Should -Be 0
    }

    It 'gives the bare name for a target of the alias class itself, from the mapping values' {
        $spn = 'HOST/app.contoso.com:445'

        @(Get-Candidate -Spn $spn -Bare) | Should -Be @('host/app.contoso.com')
        @(Get-Candidate -Spn $spn -Bare -Mapping @{}) | Should -Be @()
    }

    It 'gives the HOST name with a trailing dot, with port and instance, when asked' -ForEach @(
        @{ Spn = 'cifs/app.contoso.com.'; Expected = @('host/app.contoso.com.') }
        @{ Spn = 'cifs/app.contoso.com'; Expected = @('host/app.contoso.com.') }
        @{ Spn = 'cifs/app.contoso.com.:445/i'
            Expected = @('host/app.contoso.com.:445/i') }
        @{ Spn = 'MSSQLSvc/db.contoso.com.'; Expected = @() }
    ) {
        @(Get-Candidate -Spn $Spn -Dotted) | Should -Be $Expected
    }
}
