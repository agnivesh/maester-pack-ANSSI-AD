BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:gpoDn = 'CN={11111111-1111-1111-1111-111111111111},CN=Policies,CN=System,DC=x'
    $script:parisDn = 'CN=Paris,CN=Sites,CN=Configuration,DC=x'
    $script:berlinDn = 'CN=Berlin,CN=Sites,CN=Configuration,DC=x'

    function Get-SiteFixture {
        param([string] $Dn, [string] $Value)
        [PSCustomObject]@{
            DistinguishedName = $Dn
            Attribute         = @{ gPLink = @($Value) }
        }
    }
}

Describe 'Get-MtAnssiAdSiteGpo' {
    It 'keeps two sites linking the same GPO as separate ByGpo entries' {
        $sites = @(
            (Get-SiteFixture -Dn $script:parisDn -Value "[LDAP://$script:gpoDn;0][LDAP://$script:gpoDn;0]")
            (Get-SiteFixture -Dn $script:berlinDn -Value "[LDAP://$script:gpoDn;0]")
        )
        Mock Get-MtAnssiAdObjectSecurity -ModuleName Maester -MockWith ({ $sites }.GetNewClosure())
        $result = InModuleScope Maester -Parameters @{ Paris = $script:parisDn; Berlin = $script:berlinDn } {
            param($Paris, $Berlin)
            Get-MtAnssiAdSiteGpo -SiteDn @($Paris, $Berlin) -ProtocolEvidence ([PSCustomObject]@{})
        }

        @($result.Gpo | Sort-Object -Unique) | Should -Be @($script:gpoDn)
        @($result.ByGpo[$script:gpoDn] | Sort-Object) |
            Should -Be @($script:berlinDn, $script:parisDn)
    }
}
