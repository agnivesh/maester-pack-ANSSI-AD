BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Reason {
        param([object[]] $Object, [object[]] $Found)
        InModuleScope Maester -Parameters @{ Object = $Object; Found = $Found } {
            Get-MtAnssiAdSidHistoryUnreadReason -Object $Object -Found $Found
        }
    }

    function New-SidHolder {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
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
            'The SID history of 1 user, computer or group object(s) was not returned by the ' +
            'domain controller.')
    }

    It 'counts a null entry in the list of objects' {
        Get-Reason -Object @($null, (New-SidHolder)) -Found @() |
            Should -Match '^The SID history of 1 user, computer or group'
    }

    It 'counts a value that cannot be assessed: <Value>' -ForEach @(
        @{ Value = '1 5 0 0' }
        @{ Value = 'garbage' }
        @{ Value = 'S-1-5-x' }
        @{ Value = 'S-1-0x000000000005-32-544' }
        @{ Value = 'S-1-5-21' }
        @{ Value = 'S-1-5-21-1-2-3' }
        @{ Value = 'S-1-5-21-1-2-3-4-1104' }
    ) {
        $found = @([PSCustomObject]@{ SidHistory = @('S-1-1-0', $Value) })

        Get-Reason -Object @(New-SidHolder -SidHistory @('S-1-1-0')) -Found $found | Should -Be (
            '1 SID history value(s) could not be assessed: they are not SIDs, or they start ' +
            'with S-1-5-21 without being a domain SID with a relative identifier.')
    }

    It 'assesses every value <Value>' -ForEach @(
        @{ Value = 'S-1-5-21-1-2-3-1104' }
        @{ Value = 'S-1-5-21-3623811015-3361044348-30300820-512' }
        @{ Value = 'S-1-5-32-544' }
        @{ Value = 'S-1-5-210-1' }
    ) {
        $found = @([PSCustomObject]@{ SidHistory = @($Value) })

        Get-Reason -Object @(New-SidHolder -SidHistory @($Value)) -Found $found | Should -Be $null
    }

    It 'agrees with Get-MtAnssiAdSidRisk on which values it can assess: <Sid>' -ForEach @(
        @{ Sid = 'S-1-1-0' }
        @{ Sid = 'S-1-5-18' }
        @{ Sid = 'S-1-5-32-544' }
        @{ Sid = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464' }
        @{ Sid = 'S-1-5-21-1-2-3-500' }
        @{ Sid = 'S-1-5-21-1-2-3-1104' }
        @{ Sid = 'S-1-5-210-1' }
        @{ Sid = 'S-1-5-21' }
        @{ Sid = 'S-1-5-21-1-2-3' }
        @{ Sid = 'S-1-5-21-1-2-3-4-1104' }
        @{ Sid = 'S-1-0x000000000005-32-544' }
        @{ Sid = 'S-1-5-x' }
        @{ Sid = 'garbage' }
    ) {
        $verdict = InModuleScope Maester -Parameters @{ Sid = $Sid } {
            $risk = Get-MtAnssiAdSidRisk -Sid $Sid
            $found = @([PSCustomObject]@{ SidHistory = @($Sid) })
            $reason = Get-MtAnssiAdSidHistoryUnreadReason -Object @() -Found $found
            [PSCustomObject]@{
                Classified = ($null -ne $risk) -or ($Sid -match '^S-1-5-21(-\d+){3}-\d+$')
                Assessed   = $null -eq $reason
            }
        }

        $verdict.Assessed | Should -Be $verdict.Classified
    }

    It 'counts each value, not each object' {
        $found = @([PSCustomObject]@{ SidHistory = @('bad', 'S-1-5-21-1-2-3', 'S-1-1-0') })

        Get-Reason -Object @(New-SidHolder -SidHistory @('x')) -Found $found |
            Should -Match '^2 SID history value\(s\) could not be assessed'
    }

    It 'gives both counts when SID histories are missing and values cannot be assessed' {
        $found = @(
            [PSCustomObject]@{ SidHistory = @('bad') }
            [PSCustomObject]@{ SidHistory = @('S-1-1-0') }
        )
        $objects = @((New-SidHolder -SidHistory $null), (New-SidHolder -SidHistory $null))

        Get-Reason -Object $objects -Found $found | Should -Be (
            'The SID history of 2 user, computer or group object(s) was not returned by the ' +
            'domain controller. 1 SID history value(s) could not be assessed: they are not ' +
            'SIDs, or they start with S-1-5-21 without being a domain SID with a relative ' +
            'identifier.')
    }
}
