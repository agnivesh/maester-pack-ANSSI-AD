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
        @{ Value = ''; On = $false; Unread = $false }
        @{ Value = $null; On = $false; Unread = $false }
    ) {
        $result = Get-Gap -Configuration ([PSCustomObject]@{ DsHeuristics = $Value })

        [bool]$result.Gap | Should -Be $On
        [bool]$result.Note | Should -Be $Unread
    }

    It 'gives a gap when the configuration was not returned' {
        $result = Get-Gap -Configuration $null

        $result.Gap | Should -Match (
            'did not return the Configuration partition, so List Object mode')
        $result.Note | Should -BeNullOrEmpty
    }
}
