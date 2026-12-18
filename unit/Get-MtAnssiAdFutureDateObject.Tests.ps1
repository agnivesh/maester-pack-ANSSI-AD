BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:limit = [datetime]::new(2026, 12, 18, 12, 0, 0, [DateTimeKind]::Utc)

    function New-Row {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param([string] $Name, [AllowNull()] [string] $Created, [AllowNull()] [string] $Changed)
        $attribute = @{}
        if ($Created) { $attribute['whenCreated'] = @($Created) }
        if ($Changed) { $attribute['whenChanged'] = @($Changed) }
        [PSCustomObject]@{
            DistinguishedName = "CN=$Name,CN=Users,DC=contoso,DC=com"; Attribute = $attribute }
    }

    function Select-Future {
        param([object[]] $Row)
        InModuleScope Maester -Parameters @{ Row = $Row; Limit = $script:limit } {
            Get-MtAnssiAdFutureDateObject -Row $Row -Limit $Limit
        }
    }
}

Describe 'Get-MtAnssiAdFutureDateObject' {
    It 'returns an object created after the limit' {
        $found = Select-Future -Row @(
            (New-Row -Name 'a' -Created '20261218120001.0Z' -Changed '20261201000000.0Z'))

        @($found.Object).Count | Should -Be 1
        $found.Object[0].DistinguishedName | Should -Match '^CN=a,'
        $found.Object[0].Name | Should -Be 'a'
        $found.Object[0].Which | Should -Be 'whenCreated'
        $expected = [datetime]::new(2026, 12, 18, 12, 0, 1, [DateTimeKind]::Utc)
        $found.Object[0].Created | Should -Be $expected
        $found.Unparsed | Should -Be 0
    }

    It 'returns an object changed after the limit' {
        $found = Select-Future -Row @(
            (New-Row -Name 'a' -Created '20261201000000.0Z' -Changed '20270101000000.0Z'))

        $found.Object[0].Which | Should -Be 'whenChanged'
    }

    It 'names both dates when both are after the limit' {
        $found = Select-Future -Row @(
            (New-Row -Name 'a' -Created '20270101000000.0Z' -Changed '20270101000000.0Z'))

        $found.Object[0].Which | Should -Be 'whenCreated, whenChanged'
    }

    It 'leaves out a date at the limit or before it' {
        $found = Select-Future -Row @(
            (New-Row -Name 'a' -Created '20261218120000.0Z' -Changed '20261218115959.0Z'))

        @($found.Object).Count | Should -Be 0
    }

    It 'counts a date it cannot read as not assessed, and still judges the other' {
        $found = Select-Future -Row @(
            (New-Row -Name 'a' -Created 'bad' -Changed '20270101000000.0Z'),
            (New-Row -Name 'b' -Created 'bad' -Changed '20261201000000.0Z'))

        @($found.Object).Count | Should -Be 1
        $found.Unparsed | Should -Be 2
    }

    It 'counts a row without any date as not assessed' {
        $found = Select-Future -Row @((New-Row -Name 'a' -Created $null -Changed $null))

        @($found.Object).Count | Should -Be 0
        $found.Unparsed | Should -Be 1
    }

    It 'returns nothing for no rows' {
        $found = Select-Future -Row @()

        @($found.Object).Count | Should -Be 0
        $found.Unparsed | Should -Be 0
    }
}
