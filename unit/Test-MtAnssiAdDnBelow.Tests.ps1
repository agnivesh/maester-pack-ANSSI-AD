BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
}

Describe 'Test-MtAnssiAdDnBelow' {
    It 'returns <Want> for <Dn>' -ForEach @(
        @{ Dn = 'CN=a,CN=System,DC=x'; Want = $true }
        @{ Dn = 'CN=a,CN=b,cn=system,dc=X'; Want = $true }
        @{ Dn = 'CN=a\\,CN=System,DC=x'; Want = $true }
        @{ Dn = 'CN=a\,CN=System,DC=x'; Want = $false }
        @{ Dn = 'CN=a\\\,CN=System,DC=x'; Want = $false }
        @{ Dn = 'CN=System,DC=x'; Want = $false }
        @{ Dn = 'CN=aCN=System,DC=x'; Want = $false }
        @{ Dn = 'CN=a,CN=System,DC=x,DC=y'; Want = $false }
    ) {
        InModuleScope Maester -Parameters @{ Dn = $Dn } {
            param($Dn)
            Test-MtAnssiAdDnBelow -DistinguishedName $Dn -ContainerDn 'CN=System,DC=x'
        } | Should -Be $Want
    }
}
