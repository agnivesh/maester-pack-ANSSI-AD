BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:limit = [datetime]::new(2023, 6, 1, 0, 0, 0, [DateTimeKind]::Utc)

    function Get-Account {
        param(
            [AllowNull()] [object[]] $User,
            [AllowNull()] [object[]] $Computer
        )
        InModuleScope Maester -Parameters @{
            User = $User; Computer = $Computer; Before = $script:limit
        } {
            Get-MtAnssiAdOldPasswordAccount -User $User -Computer $Computer -Before $Before
        }
    }

    function New-Account {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param([string] $Name = 'account', [AllowNull()] [object] $Set = $null)
        [PSCustomObject]@{
            SamAccountName    = $Name
            DistinguishedName = "CN=$Name,CN=Users,DC=contoso,DC=com"
            Enabled           = $true
            PasswordLastSet   = $Set
            LastLogonDate     = $null
        }
    }
}

Describe 'Get-MtAnssiAdOldPasswordAccount' {
    It 'returns a user and a computer whose password is older than the limit as assessed' {
        $old = $script:limit.AddDays(-1)

        $found = @(Get-Account -User @(New-Account -Name 'old' -Set $old) `
                -Computer @(New-Account -Name 'PC$' -Set $old))

        $found.Count | Should -Be 2
        $found[0].Type | Should -Be 'User'
        $found[0].Name | Should -Be 'old'
        $found[0].DistinguishedName | Should -Match '^CN=old,'
        $found[0].Enabled | Should -BeTrue
        $found[1].Type | Should -Be 'Computer'
        @($found | Where-Object Assessed -EQ $true).Count | Should -Be 2
    }

    It 'leaves out a password set exactly at the limit or later' {
        $users = @((New-Account -Set $script:limit),
            (New-Account -Set $script:limit.AddDays(1)))

        $found = @(Get-Account -User $users -Computer @())

        $found.Count | Should -Be 0
    }

    It 'compares a local time with the limit as UTC, whatever the offset of the machine' {
        # The raw ticks of a local time differ from its UTC ticks by the offset of the machine.
        # Without the conversion, one of the two cases below fails on any machine not in UTC.
        $before = [datetime]::SpecifyKind($script:limit.AddMinutes(-1), 'Utc').ToLocalTime()
        $after = [datetime]::SpecifyKind($script:limit.AddMinutes(1), 'Utc').ToLocalTime()

        @(Get-Account -User @(New-Account -Name 'before' -Set $before) -Computer @()).Count |
            Should -Be 1
        @(Get-Account -User @(New-Account -Name 'after' -Set $after) -Computer @()).Count |
            Should -Be 0
    }

    It 'returns an account without a date as not assessed (<Name>)' -ForEach @(
        @{ Name = 'null'; Set = $null }
        @{ Name = 'text'; Set = '2020-01-01' }
        @{ Name = 'number'; Set = 0 }
    ) {
        $found = @(Get-Account -User @(New-Account -Set $Set) `
                -Computer @(New-Account -Name 'PC$' -Set $Set))

        $found.Count | Should -Be 2
        @($found | Where-Object Assessed -EQ $false).Count | Should -Be 2
    }

    It 'returns an account without the property as not assessed' {
        $user = New-Account
        $user.PSObject.Properties.Remove('PasswordLastSet')

        $found = @(Get-Account -User @($user) -Computer @())

        $found.Count | Should -Be 1
        $found[0].Assessed | Should -BeFalse
    }

    It 'returns a null entry of either list as not assessed' {
        $found = @(Get-Account -User @($null) -Computer @($null))

        $found.Count | Should -Be 2
        @($found | Where-Object Assessed -EQ $false).Count | Should -Be 2
    }

    It 'returns disabled accounts too' {
        $user = New-Account -Set $script:limit.AddYears(-1)
        $user.Enabled = $false

        $found = @(Get-Account -User @($user) -Computer @())

        $found.Count | Should -Be 1
        $found[0].Enabled | Should -BeFalse
    }

    It 'returns nothing for no accounts' {
        @(Get-Account -User $null -Computer $null).Count | Should -Be 0
        @(Get-Account -User @() -Computer @()).Count | Should -Be 0
    }
}
