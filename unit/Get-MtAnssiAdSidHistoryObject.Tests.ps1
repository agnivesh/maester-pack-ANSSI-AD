BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    # The collector returns users and computers with a LastLogonDate, groups without one.
    function Get-ItemFixture {
        param([string] $Name = 'alice', [object] $SidHistory = @(), [switch] $NoLogon)
        $item = [ordered]@{
            SamAccountName    = $Name
            DistinguishedName = "CN=$Name,OU=Migrated,DC=north,DC=corp,DC=com"
            SidHistory        = $SidHistory
        }
        if (-not $NoLogon) { $item.LastLogonDate = [datetime]'2026-09-01' }
        [PSCustomObject]$item
    }

    function Find-Object {
        param([object[]] $User, [object[]] $Computer, [object[]] $Group)
        InModuleScope Maester -Parameters @{ U = $User; C = $Computer; G = $Group } {
            , @(Get-MtAnssiAdSidHistoryObject -User $U -Computer $C -Group $G)
        }
    }
}

Describe 'Get-MtAnssiAdSidHistoryObject' {
    It 'returns users, computers and groups that have a SID history, with their type' {
        $user = Get-ItemFixture -Name 'u1' -SidHistory @('S-1-5-21-1-2-3-1104')
        $computer = Get-ItemFixture -Name 'c1$' -SidHistory @('S-1-5-21-1-2-3-1105')
        $group = Get-ItemFixture -Name 'g1' -SidHistory @('S-1-5-21-1-2-3-1106') -NoLogon
        $result = Find-Object -User @($user) -Computer @($computer) -Group @($group)

        $result.Count | Should -Be 3
        $result[0].Type | Should -Be 'User'
        $result[0].Name | Should -Be 'u1'
        $result[1].Type | Should -Be 'Computer'
        $result[2].Type | Should -Be 'Group'
        $result[2].SidHistory | Should -Be 'S-1-5-21-1-2-3-1106'
    }

    It 'keeps the distinguished name of the object' {
        $user = Get-ItemFixture -Name 'u1' -SidHistory @('S-1-5-21-1-2-3-1104')
        $result = Find-Object -User @($user) -Computer @() -Group @()

        $result[0].DistinguishedName | Should -Be 'CN=u1,OU=Migrated,DC=north,DC=corp,DC=com'
    }

    It 'ignores objects with an empty SID history' {
        $result = Find-Object -User @(
            Get-ItemFixture -Name 'none'
            Get-ItemFixture -Name 'null' -SidHistory $null
            Get-ItemFixture -Name 'has' -SidHistory @('S-1-5-21-1-2-3-1104')
        ) -Computer @() -Group @()

        $result.Count | Should -Be 1
        $result[0].Name | Should -Be 'has'
    }

    It 'does not count a blank entry as a SID: <Case>' -ForEach @(
        @{ Case = 'empty text'; SidHistory = '' }
        @{ Case = 'array of an empty text'; SidHistory = @('') }
        @{ Case = 'array of a null'; SidHistory = @($null) }
        @{ Case = 'array of spaces'; SidHistory = @('  ') }
        @{ Case = 'object with a null Value'; SidHistory = @([PSCustomObject]@{ Value = $null }) }
    ) {
        $user = Get-ItemFixture -Name 'blank' -SidHistory $SidHistory

        $result = Find-Object -User @($user) -Computer @() -Group @()

        $result.Count | Should -Be 0
    }

    It 'keeps only the SIDs of a SID history that also holds blank entries' {
        $user = Get-ItemFixture -SidHistory @($null, '', 'S-1-5-21-1-2-3-1104')

        $result = Find-Object -User @($user) -Computer @() -Group @()

        $result.Count | Should -Be 1
        $result[0].SidHistory.Count | Should -Be 1
        $result[0].SidHistory[0] | Should -Be 'S-1-5-21-1-2-3-1104'
    }

    It 'keeps every value of a SID history' {
        $values = @('S-1-5-21-1-2-3-1104', 'S-1-5-21-4-5-6-1104')
        $result = Find-Object -User @(Get-ItemFixture -SidHistory $values) -Computer @() -Group @()

        $result.Count | Should -Be 1
        $result[0].SidHistory.Count | Should -Be 2
        $result[0].SidHistory[1] | Should -Be 'S-1-5-21-4-5-6-1104'
    }

    It 'keeps the last logon of the object' {
        $user = Get-ItemFixture -SidHistory @('S-1-1-0')
        $result = Find-Object -User @($user) -Computer @() -Group @()

        $result[0].LastLogonDate | Should -Be ([datetime]'2026-09-01')
    }

    It 'returns no last logon for a group, which has none' {
        $group = Get-ItemFixture -Name 'g1' -SidHistory @('S-1-1-0') -NoLogon
        $result = Find-Object -User @() -Computer @() -Group @($group)

        $result[0].LastLogonDate | Should -Be $null
    }

    It 'reads SIDs that are objects with a Value property' {
        $sid = [PSCustomObject]@{ Value = 'S-1-5-21-3623811015-3361044348-30300820-1104' }
        $result = Find-Object -User @(Get-ItemFixture -SidHistory @($sid)) -Computer @() -Group @()

        $result[0].SidHistory[0] | Should -Be 'S-1-5-21-3623811015-3361044348-30300820-1104'
        $result[0].SidHistory[0] | Should -BeOfType [string]
    }

    It 'reads SIDs given as a single text value and returns them as an array' {
        $user = Get-ItemFixture -SidHistory 'S-1-5-21-1-2-3-1104'
        $result = Find-Object -User @($user) -Computer @() -Group @()

        $result[0].SidHistory -is [object[]] | Should -Be $true
        $result[0].SidHistory.Count | Should -Be 1
        $result[0].SidHistory[0] | Should -Be 'S-1-5-21-1-2-3-1104'
    }

    It 'writes nothing without data' {
        $result = InModuleScope Maester {
            Get-MtAnssiAdSidHistoryObject -User $null -Computer $null -Group $null
        }

        $null -eq $result | Should -Be $true
    }
}
