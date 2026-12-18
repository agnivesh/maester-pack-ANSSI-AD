BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-LeftOut {
        param([string[]] $Kind = @())
        $row = @($Kind | ForEach-Object { [PSCustomObject]@{ Kind = $_ } })
        InModuleScope Maester -Parameters @{ Row = $row } {
            param($Row)
            Get-MtAnssiAdDnsZoneLeftOut -Zone $Row
        }
    }
}

Describe 'Get-MtAnssiAdDnsZoneLeftOut' {
    It 'is empty for no row and for zones only' {
        Get-LeftOut | Should -BeExactly ''
        Get-LeftOut -Kind 'Zone', 'Zone' | Should -BeExactly ''
    }

    It 'counts each kind that is no zone, in a fixed order' {
        Get-LeftOut -Kind 'Internal', 'Zone', 'RootHint', 'RootHint', 'Conflict' |
            Should -BeExactly ('Left out: 1 conflict object(s), 2 RootDNSServers object(s), ' +
                '1 object(s) whose name starts with two dots. ')
    }

    It 'names only the kinds that were found' {
        Get-LeftOut -Kind 'RootHint' | Should -BeExactly 'Left out: 1 RootDNSServers object(s). '
    }
}
