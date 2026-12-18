BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Candidate {
        param([string] $Spn, [hashtable] $Mapping = @{ cifs = 'host'; http = 'host' },
            [switch] $Doubt)
        InModuleScope Maester -Parameters @{ Spn = $Spn; Mapping = $Mapping; Doubt = $Doubt } {
            param($Spn, $Mapping, $Doubt)
            Get-MtAnssiAdSpnCandidate -ServicePrincipalName $Spn -Mapping $Mapping -Doubt:$Doubt
        }
    }
}

Describe 'Get-MtAnssiAdSpnCandidate' {
    Context 'the names that settle a target (held)' {
        It 'names the SPN itself and the HOST name of a mapped class, in lower case' {
            Get-Candidate -Spn 'CIFS/App1.Contoso.com' |
                Should -Be @('cifs/app1.contoso.com', 'host/app1.contoso.com')
        }

        It 'keeps the port in the HOST name' {
            Get-Candidate -Spn 'http/app1.contoso.com:8080' |
                Should -Be @('http/app1.contoso.com:8080', 'host/app1.contoso.com:8080')
        }

        It 'keeps the instance in the HOST name' {
            Get-Candidate -Spn 'cifs/app.contoso.com/instance' |
                Should -Be @('cifs/app.contoso.com/instance', 'host/app.contoso.com/instance')
        }

        It 'keeps the port and the instance together' {
            Get-Candidate -Spn 'cifs/app.contoso.com:445/inst' |
                Should -Contain 'host/app.contoso.com:445/inst'
        }

        It 'names only the SPN itself for a class without an alias' {
            Get-Candidate -Spn 'MSSQLSvc/db1.contoso.com:1433' |
                Should -Be @('mssqlsvc/db1.contoso.com:1433')
        }

        It 'keeps the trailing dot, in the SPN and in the HOST name' {
            Get-Candidate -Spn 'cifs/app1.contoso.com.' |
                Should -Be @('cifs/app1.contoso.com.', 'host/app1.contoso.com.')
        }

        It 'keeps the exact name when the host is empty, as for an IPv6 address' {
            Get-Candidate -Spn 'cifs/::1' | Should -Contain 'cifs/::1'
        }

        It 'returns nothing for a value without a slash or a class' -ForEach @(
            @{ Spn = 'app1' }
            @{ Spn = '/app1.contoso.com' }
        ) {
            @(Get-Candidate -Spn $Spn).Count | Should -Be 0
            @(Get-Candidate -Spn $Spn -Doubt).Count | Should -Be 0
        }
    }

    Context 'the names that leave a target in doubt' {
        It 'gives the other forms of <Spn>' -ForEach @(
            @{ Spn = 'cifs/app.contoso.com'
                Expected = @('cifs/app.contoso.com.', 'host/app.contoso.com.') }
            @{ Spn = 'cifs/app.contoso.com.'
                Expected = @('cifs/app.contoso.com', 'host/app.contoso.com') }
            @{ Spn = 'cifs/app.contoso.com:445'
                Expected = @('cifs/app.contoso.com.:445', 'host/app.contoso.com.:445',
                    'host/app.contoso.com', 'host/app.contoso.com.') }
            @{ Spn = 'cifs/app.contoso.com/inst'
                Expected = @('cifs/app.contoso.com./inst', 'host/app.contoso.com./inst',
                    'host/app.contoso.com', 'host/app.contoso.com.') }
            @{ Spn = 'MSSQLSvc/db.contoso.com:1433'
                Expected = @('mssqlsvc/db.contoso.com.:1433') }
            @{ Spn = 'HOST/app.contoso.com:445'
                Expected = @('host/app.contoso.com.:445', 'host/app.contoso.com',
                    'host/app.contoso.com.') }
        ) {
            $names = @(Get-Candidate -Spn $Spn -Doubt)

            $names | Sort-Object | Should -Be @($Expected | Sort-Object)
        }

        It 'never repeats a held name' {
            $held = @(Get-Candidate -Spn 'cifs/app.contoso.com:445')
            $doubt = @(Get-Candidate -Spn 'cifs/app.contoso.com:445' -Doubt)

            @($doubt | Where-Object { $_ -in $held }).Count | Should -Be 0
        }

        It 'gives the bare name for a target of the alias class itself, from the mapping values' {
            Get-Candidate -Spn 'HOST/app.contoso.com:445' -Doubt |
                Should -Contain 'host/app.contoso.com'
            Get-Candidate -Spn 'HOST/app.contoso.com:445' -Doubt -Mapping @{} |
                Should -Not -Contain 'host/app.contoso.com'
        }
    }
}
