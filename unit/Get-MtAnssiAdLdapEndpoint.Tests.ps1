BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Evidence {
        param(
            [object] $TlsMode = 'Ldaps',
            [object] $Server = 'dc1.contoso.com',
            [object] $NamingContext = 'DC=contoso,DC=com',
            [object] $SkipCertificateCheck = $false
        )
        [PSCustomObject]@{
            ResolvedServer       = $Server
            ResolvedDomain       = 'contoso.com'
            AuthenticationMode   = 'Negotiate'
            TlsMode              = $TlsMode
            SkipCertificateCheck = $SkipCertificateCheck
            DefaultNamingContext = $NamingContext
        }
    }

    function Get-Endpoint {
        param([AllowNull()] [object] $Evidence)
        InModuleScope Maester -Parameters @{ Evidence = $Evidence } {
            param($Evidence)
            Get-MtAnssiAdLdapEndpoint -Evidence $Evidence
        }
    }
}

Describe 'Get-MtAnssiAdLdapEndpoint' {
    Context 'TLS mode of Maester connection' {
        It 'uses port 636 with SSL for Ldaps' {
            $endpoint = Get-Endpoint -Evidence (Get-Evidence -TlsMode 'Ldaps')

            $endpoint.Port | Should -Be 636
            $endpoint.TlsMode | Should -BeExactly 'Ldaps'
        }

        It 'uses port 389 with StartTLS for StartTls' {
            $endpoint = Get-Endpoint -Evidence (Get-Evidence -TlsMode 'StartTls')

            $endpoint.Port | Should -Be 389
            $endpoint.TlsMode | Should -BeExactly 'StartTls'
        }

        It 'reads the TLS mode whatever its case' {
            $endpoint = Get-Endpoint -Evidence (Get-Evidence -TlsMode 'starttls')

            $endpoint.Port | Should -Be 389
            $endpoint.TlsMode | Should -BeExactly 'StartTls'
        }

        It 'refuses a TLS mode that is <Label>' -ForEach @(
            @{ Label = 'missing'; TlsMode = $null }
            @{ Label = 'empty'; TlsMode = '' }
            @{ Label = 'plain LDAP'; TlsMode = 'None' }
            @{ Label = 'Auto, not resolved'; TlsMode = 'Auto' }
        ) {
            { Get-Endpoint -Evidence (Get-Evidence -TlsMode $TlsMode) } |
                Should -Throw '*TLS mode*'
        }
    }

    Context 'domain controller and naming context' {
        It 'returns the server and the search base of Maester connection' {
            $endpoint = Get-Endpoint -Evidence (Get-Evidence)

            $endpoint.Server | Should -Be 'dc1.contoso.com'
            $endpoint.SearchBase | Should -Be 'DC=contoso,DC=com'
        }

        It 'refuses evidence without a domain controller (<Label>)' -ForEach @(
            @{ Label = 'null'; Server = $null }
            @{ Label = 'blank'; Server = ' ' }
        ) {
            { Get-Endpoint -Evidence (Get-Evidence -Server $Server) } |
                Should -Throw '*ResolvedServer*'
        }

        It 'refuses evidence without a naming context (<Label>)' -ForEach @(
            @{ Label = 'null'; NamingContext = $null }
            @{ Label = 'empty'; NamingContext = '' }
        ) {
            { Get-Endpoint -Evidence (Get-Evidence -NamingContext $NamingContext) } |
                Should -Throw '*DefaultNamingContext*'
        }

        It 'refuses missing evidence' {
            { Get-Endpoint -Evidence $null } | Should -Throw '*ProtocolEvidence*'
        }
    }

    Context 'certificate check' {
        It 'skips the certificate check only when Maester skipped it' {
            $endpoint = Get-Endpoint -Evidence (Get-Evidence -SkipCertificateCheck $true)

            $endpoint.SkipCertificateCheck | Should -Be $true
        }

        It 'checks the certificate when the value is <Label>' -ForEach @(
            @{ Label = 'false'; Value = $false }
            @{ Label = 'missing'; Value = $null }
            @{ Label = 'the text False'; Value = 'False' }
            @{ Label = 'a number'; Value = 1 }
        ) {
            $endpoint = Get-Endpoint -Evidence (Get-Evidence -SkipCertificateCheck $Value)

            $endpoint.SkipCertificateCheck | Should -Be $false
        }
    }
}
