BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-SpnHost {
        param([AllowNull()] [AllowEmptyString()] [string] $Spn)
        InModuleScope Maester -Parameters @{ Spn = $Spn } {
            param($Spn)
            Get-MtAnssiAdSpnHost -ServicePrincipalName $Spn
        }
    }
}

Describe 'Get-MtAnssiAdSpnHost' {
    It 'returns <Expected> for <Spn>' -ForEach @(
        @{ Spn = 'cifs/dc1.contoso.com'; Expected = 'dc1.contoso.com' }
        @{ Spn = 'ldap/dc1.contoso.com:389'; Expected = 'dc1.contoso.com' }
        @{ Spn = 'ldap/dc1.contoso.com/contoso.com'; Expected = 'dc1.contoso.com' }
        @{ Spn = 'HOST/ALT'; Expected = 'ALT' }
        @{ Spn = 'cifs/alt.contoso.com.'; Expected = 'alt.contoso.com' }
        @{ Spn = 'http/web.contoso.com.:8080'; Expected = 'web.contoso.com' }
    ) {
        Get-SpnHost -Spn $Spn | Should -BeExactly $Expected
    }

    It 'returns an empty string for <Label>' -ForEach @(
        @{ Label = 'a name without a host part'; Spn = 'cifs' }
        @{ Label = 'an empty name'; Spn = '' }
        @{ Label = 'no name'; Spn = $null }
    ) {
        Get-SpnHost -Spn $Spn | Should -BeExactly ''
    }
}
