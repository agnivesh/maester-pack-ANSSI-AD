BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:evidence = [PSCustomObject]@{
        ResolvedServer = 'dc1.contoso.com'; TlsMode = 'Ldaps'
        SkipCertificateCheck = $false; DefaultNamingContext = 'DC=contoso,DC=com'
    }
    $script:state = [PSCustomObject]@{
        RootDSE = [PSCustomObject]@{
            ConfigurationNamingContext = 'CN=Configuration,DC=contoso,DC=com'
        }
        ProtocolEvidence = $script:evidence
    }

    function Read-Mapping {
        param([object] $State = $script:state)
        InModuleScope Maester -Parameters @{ State = $State } {
            param($State)
            Read-MtAnssiAdSpnMapping -State $State
        }
    }
}

Describe 'Read-MtAnssiAdSpnMapping' {
    It 'reads sPNMappings of CN=Directory Service and returns the table' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith {
            [PSCustomObject]@{
                DistinguishedName = $SearchBase
                Attribute         = @{ sPNMappings = @('host=cifs,http') }
            }
        }

        $read = Read-Mapping

        $read.Reason | Should -BeNullOrEmpty
        $read.Mapping['cifs'] | Should -Be 'host'
        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $SearchBase -eq ('CN=Directory Service,CN=Windows NT,CN=Services,' +
                'CN=Configuration,DC=contoso,DC=com') -and
            $Scope -eq 'Base'
        }
    }

    It 'gives a reason and no table when the attribute came back empty' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith {
            [PSCustomObject]@{ DistinguishedName = $SearchBase; Attribute = @{} }
        }

        $read = Read-Mapping

        $read.Mapping | Should -Be $null
        $read.Reason | Should -Match 'sPNMappings'
    }

    It 'treats values that parse to nothing as not read, with a reason' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith {
            [PSCustomObject]@{ DistinguishedName = $SearchBase; Attribute = @{
                    sPNMappings = @('nonsense', 'host=') } }
        }

        $read = Read-Mapping

        $read.Mapping | Should -Be $null
        $read.Reason | Should -Match 'no usable'
    }

    It 'gives a reason when the search fails' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'boom' }

        $read = Read-Mapping

        $read.Mapping | Should -Be $null
        $read.Reason | Should -Match 'boom'
    }

    It 'gives a reason without a search when the RootDSE names no configuration' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'no search expected' }
        $state = [PSCustomObject]@{
            RootDSE = [PSCustomObject]@{}; ProtocolEvidence = $script:evidence
        }

        (Read-Mapping -State $state).Reason | Should -Match 'configuration'
    }
}
