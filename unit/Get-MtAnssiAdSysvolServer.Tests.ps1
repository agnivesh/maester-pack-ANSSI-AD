BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Server {
        param([object] $Domain, [object[]] $DomainController)
        InModuleScope Maester -Parameters @{ Domain = $Domain; Dc = $DomainController } {
            param($Domain, $Dc)
            Get-MtAnssiAdSysvolServer -Domain $Domain -DomainController $Dc
        }
    }
}

Describe 'Get-MtAnssiAdSysvolServer' {
    It 'names the domain, the forest, the NetBIOS name and every domain controller' {
        $domain = [PSCustomObject]@{
            DnsRoot = 'child.contoso.com'; Forest = 'contoso.com'; NetBIOSName = 'CHILD'
        }
        $dc = @(
            [PSCustomObject]@{ Name = 'DC1'; DnsHostName = 'dc1.child.contoso.com' }
            [PSCustomObject]@{ Name = 'ROOTDC'; DnsHostName = 'rootdc.contoso.com' }
        )

        $result = Get-Server -Domain $domain -DomainController $dc

        @($result | Sort-Object) | Should -Be @('CHILD', 'child.contoso.com', 'contoso.com',
            'DC1', 'dc1.child.contoso.com', 'ROOTDC', 'rootdc.contoso.com')
    }

    It 'leaves out names that were not read' {
        $domain = [PSCustomObject]@{ DnsRoot = 'contoso.com'; Forest = ''; NetBIOSName = $null }
        $dc = @([PSCustomObject]@{ Name = ''; DnsHostName = 'dc1.contoso.com' })

        @(Get-Server -Domain $domain -DomainController $dc) |
            Should -Be @('contoso.com', 'dc1.contoso.com', 'dc1')
    }
}
