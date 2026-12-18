BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Link {
        param([hashtable] $Attribute = @{}, [string[]] $Class = @('top', 'msPKI-Enterprise-Oid'))
        $item = [PSCustomObject]@{
            DistinguishedName = 'CN=1.A,CN=OID,CN=x'; Name = '1.A'; ObjectClass = $Class
            Attribute         = $Attribute
        }
        InModuleScope Maester -Parameters @{ Item = $item } {
            param($Item)
            Get-MtAnssiAdOidGroupLink -OidObject @($Item)
        }
    }
}

Describe 'Get-MtAnssiAdOidGroupLink' {
    It 'maps the policy OID to the group, without regard to case' {
        $result = Get-Link -Attribute @{
            'msPKI-Cert-Template-OID' = @('1.2.AB'); 'msDS-OIDToGroupLink' = @('CN=G,DC=x') }

        $result.Group['1.2.ab'] | Should -Be 'CN=G,DC=x'
        $result.Unread.Count | Should -Be 0
    }

    It 'maps nothing for an OID object without link' {
        $result = Get-Link -Attribute @{ 'msPKI-Cert-Template-OID' = @('1.2') }

        $result.Group.Count | Should -Be 0
        $result.Unread.Count | Should -Be 0
        $result.Known.Contains('1.2') | Should -BeTrue
    }

    It 'does not map an OID object whose <Name>' -ForEach @(
        @{ Name = 'class was not returned'; Class = @()
            Attribute = @{ 'msPKI-Cert-Template-OID' = @('1.2'); 'msDS-OIDToGroupLink' = @('CN=G') } }
        @{ Name = 'policy was not returned'; Class = @('top', 'msPKI-Enterprise-Oid')
            Attribute = @{ 'msDS-OIDToGroupLink' = @('CN=G') } }
        @{ Name = 'policy was not returned, with no link seen'
            Class = @('top', 'msPKI-Enterprise-Oid'); Attribute = @{} }
        @{ Name = 'link is not a distinguished name'; Class = @('top', 'msPKI-Enterprise-Oid')
            Attribute = @{ 'msPKI-Cert-Template-OID' = @('1.2'); 'msDS-OIDToGroupLink' = @('x') } }
    ) {
        $result = Get-Link -Attribute $Attribute -Class $Class

        $result.Group.Count | Should -Be 0
        $result.Unread.Count | Should -Be 1
        $result.Unread[0].Problem | Should -Not -BeNullOrEmpty
    }

    It 'merges the groups of OID objects with the same policy OID, without regard to case' {
        $item = @(
            @('CN=a', 'CN=G1,DC=x'), @('CN=b', 'CN=G2,DC=x'), @('CN=c', 'CN=g1,DC=x')
        ) | ForEach-Object {
            [PSCustomObject]@{
                DistinguishedName = $_[0]; Name = 'x'; ObjectClass = @('top')
                Attribute         = @{ 'msPKI-Cert-Template-OID' = @('1.2')
                    'msDS-OIDToGroupLink' = @($_[1]) }
            }
        }
        $result = InModuleScope Maester -Parameters @{ Item = $item } {
            param($Item)
            Get-MtAnssiAdOidGroupLink -OidObject $Item
        }

        @($result.Group['1.2']).Count | Should -Be 2
        $result.Group['1.2'] | Should -Contain 'CN=G2,DC=x'
    }
}
