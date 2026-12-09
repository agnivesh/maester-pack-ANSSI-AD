BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Reason {
        param([object[]] $Object, [object[]] $Found)
        InModuleScope Maester -Parameters @{ Object = $Object; Found = $Found } {
            Get-MtAnssiAdSidHistoryUnreadReason -Object $Object -Found $Found
        }
    }

    function New-SidHolder {
        param([object] $SidHistory = @())
        [PSCustomObject]@{ SamAccountName = 'a'; SidHistory = $SidHistory }
    }
}

Describe 'Get-MtAnssiAdSidHistoryUnreadReason' {
    It 'returns null when every SID history was read: <Case>' -ForEach @(
        @{ Case = 'empty SID histories'; Found = @()
            Object = @(
                [PSCustomObject]@{ SidHistory = @() }
                [PSCustomObject]@{ SidHistory = @() }
            ) }
        @{ Case = 'SIDs'; Object = @([PSCustomObject]@{ SidHistory = @('S-1-1-0') })
            Found = @([PSCustomObject]@{ SidHistory = @('S-1-1-0', 'S-1-5-21-1-2-3-1104') }) }
        @{ Case = 'no objects'; Object = @(); Found = @() }
        @{ Case = 'null lists'; Object = $null; Found = $null }
    ) {
        Get-Reason -Object $Object -Found $Found | Should -Be $null
    }

    It 'counts an object whose SID history was not returned' {
        $objects = @((New-SidHolder -SidHistory $null), (New-SidHolder))
        $reason = Get-Reason -Object $objects -Found @()

        $reason | Should -Be (
            'The SID history of 1 user, computer or group object(s) could not be read: the ' +
            'domain controller did not return it, or it holds a value that is not a SID.')
    }

    It 'counts a null entry in the list of objects' {
        Get-Reason -Object @($null, (New-SidHolder)) -Found @() |
            Should -Match '^The SID history of 1 user, computer or group'
    }

    It 'counts an object whose SID history holds a value that is not a SID: <Value>' -ForEach @(
        @{ Value = '1 5 0 0' }
        @{ Value = 'garbage' }
        @{ Value = 'S-1-5-x' }
    ) {
        $found = @([PSCustomObject]@{ SidHistory = @('S-1-1-0', $Value) })

        Get-Reason -Object @(New-SidHolder -SidHistory @('S-1-1-0')) -Found $found |
            Should -Match '^The SID history of 1 user, computer or group'
    }

    It 'adds the objects not returned and the objects with a value that is not a SID' {
        $found = @(
            [PSCustomObject]@{ SidHistory = @('bad') }
            [PSCustomObject]@{ SidHistory = @('S-1-1-0') }
        )

        Get-Reason -Object @((New-SidHolder -SidHistory $null), (New-SidHolder -SidHistory $null)) `
            -Found $found | Should -Match '^The SID history of 3 user, computer or group'
    }
}
