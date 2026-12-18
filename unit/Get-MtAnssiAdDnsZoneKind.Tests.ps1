BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Kind {
        param([string] $Name)
        InModuleScope Maester -Parameters @{ Name = $Name } { Get-MtAnssiAdDnsZoneKind -Name $Name }
    }
}

Describe 'Get-MtAnssiAdDnsZoneKind' {
    It 'tells <Name> as <Kind>' -ForEach @(
        @{ Name = 'contoso.com'; Kind = 'Zone' }
        @{ Name = '_msdcs.contoso.com'; Kind = 'Zone' }
        @{ Name = 'a.com\0ACNF:11111111-2222-3333-4444-555555555555'; Kind = 'Conflict' }
        @{ Name = "a.com`nCNF:11111111-2222-3333-4444-555555555555"; Kind = 'Conflict' }
        @{ Name = 'RootDNSServers'; Kind = 'RootHint' }
        @{ Name = 'rootdnsservers'; Kind = 'RootHint' }
        @{ Name = '..TrustAnchors'; Kind = 'Internal' }
        @{ Name = '..Cache'; Kind = 'Internal' }
        @{ Name = 'a..b.com'; Kind = 'Zone' }
        @{ Name = 'RootDNSServers.contoso.com'; Kind = 'Zone' }
    ) {
        Get-Kind -Name $Name | Should -Be $Kind
    }
}
