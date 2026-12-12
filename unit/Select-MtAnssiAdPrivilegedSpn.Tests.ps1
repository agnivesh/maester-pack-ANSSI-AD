BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:hosts = @{ 'dc1.contoso.com' = $true; 'DC1' = $true }
    $script:spns = @{
        'ldap/7a1f3c2e-0b4d-4e5f-9a8b-1c2d3e4f5a6b._msdcs.contoso.com' = $true
        ('E3514235-4B06-11D1-AB04-00C04FC2DCD2/' +
            '7a1f3c2e-0b4d-4e5f-9a8b-1c2d3e4f5a6b/contoso.com') = $true
    }

    function Select-Spn {
        param([AllowNull()] [string[]] $Spn)
        $parameters = @{ Spn = $Spn; Hosts = $script:hosts; Spns = $script:spns }
        InModuleScope Maester -Parameters $parameters {
            param($Spn, $Hosts, $Spns)
            Select-MtAnssiAdPrivilegedSpn -ServicePrincipalName $Spn -ControllerHost $Hosts `
                -ControllerSpn $Spns
        }
    }
}

Describe 'Select-MtAnssiAdPrivilegedSpn' {
    It 'keeps <Spn>' -ForEach @(
        @{ Spn = 'cifs/dc1.contoso.com' }
        @{ Spn = 'cifs/DC1' }
        @{ Spn = 'ldap/dc1.contoso.com:389' }
        @{ Spn = 'ldap/dc1.contoso.com/contoso.com' }
        @{ Spn = 'HOST/Dc1.Contoso.Com' }
        @{ Spn = 'krbtgt/CONTOSO.COM' }
        @{ Spn = 'krbtgt/anything' }
        @{ Spn = 'ldap/7a1f3c2e-0b4d-4e5f-9a8b-1c2d3e4f5a6b._msdcs.contoso.com' }
        @{ Spn = ('E3514235-4B06-11D1-AB04-00C04FC2DCD2/' +
                '7a1f3c2e-0b4d-4e5f-9a8b-1c2d3e4f5a6b/contoso.com') }
        @{ Spn = 'LDAP/7A1F3C2E-0B4D-4E5F-9A8B-1C2D3E4F5A6B._MSDCS.CONTOSO.COM' }
    ) {
        @(Select-Spn -Spn @($Spn)) | Should -Be @($Spn)
    }

    It 'drops <Spn>' -ForEach @(
        @{ Spn = 'cifs/app1.contoso.com' }
        @{ Spn = 'cifs/dc10.contoso.com' }
        @{ Spn = 'http/web:8080' }
        @{ Spn = 'krbtgtx/CONTOSO.COM' }
        @{ Spn = 'cifs' }
        @{ Spn = '' }
        @{ Spn = 'ldap/00000000-0000-0000-0000-000000000000._msdcs.contoso.com' }
    ) {
        @(Select-Spn -Spn @($Spn)).Count | Should -Be 0
    }

    It 'keeps only the privileged names, in order' {
        $spns = @('cifs/app1', 'cifs/DC1', 'http/web', 'krbtgt/CONTOSO')

        @(Select-Spn -Spn $spns) -join ',' | Should -BeExactly 'cifs/DC1,krbtgt/CONTOSO'
    }

    It 'returns nothing for no names' {
        @(Select-Spn -Spn $null).Count | Should -Be 0
    }
}
