BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Gap {
        param([AllowNull()] [object] $Configuration)
        $state = [PSCustomObject]@{ Configuration = $Configuration }
        InModuleScope Maester -Parameters @{ State = $state } {
            param($State)
            Get-MtAnssiAdListObjectGap -State $State
        }
    }
}

Describe 'Get-MtAnssiAdListObjectGap' {
    It 'reads <Value> as mode on: <On>, unread: <Unread>' -ForEach @(
        @{ Value = '001'; On = $true; Unread = $false }
        @{ Value = '0010'; On = $true; Unread = $false }
        @{ Value = '000'; On = $false; Unread = $false }
        @{ Value = '002'; On = $false; Unread = $false }
        @{ Value = '100'; On = $false; Unread = $false }
        @{ Value = '11'; On = $false; Unread = $false }
        @{ Value = ''; On = $false; Unread = $true }
        @{ Value = $null; On = $false; Unread = $true }
    ) {
        $result = Get-Gap -Configuration ([PSCustomObject]@{ DsHeuristics = $Value })

        [bool]$result.Gap | Should -Be $On
        [bool]$result.Note | Should -Be $Unread
    }

    It 'says that the value was not read when the configuration was not returned' {
        $result = Get-Gap -Configuration $null

        $result.Gap | Should -BeNullOrEmpty
        $result.Note | Should -Match 'returned no value'
    }
}
