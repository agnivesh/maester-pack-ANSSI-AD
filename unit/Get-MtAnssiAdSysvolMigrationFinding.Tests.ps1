BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Judge {
        param(
            [AllowNull()] [string] $GlobalFlag,
            [object[]] $Local = @(),
            [int] $Frs = 0
        )
        InModuleScope Maester -Parameters @{ G = $GlobalFlag; L = $Local; F = $Frs } {
            Get-MtAnssiAdSysvolMigrationFinding -GlobalFlag $G -Local $L -FrsMemberCount $F
        }
    }

    function Get-LocalFixture {
        param([string] $Name = 'DC1', [AllowNull()] [string] $Value)
        [PSCustomObject]@{ Name = $Name; Value = $Value }
    }
}

Describe 'Get-MtAnssiAdSysvolMigrationFinding' {
    Context 'global state' {
        It 'accepts Eliminated (48)' {
            $result = Judge -GlobalFlag '48'

            $result.Unfinished.Count | Should -Be 0
            $result.Unassessed.Count | Should -Be 0
            $result.NoState | Should -BeFalse
        }

        It 'finds the <State> state (<Value>) unfinished' -ForEach @(
            @{ Value = '16'; State = 'Prepared' }
            @{ Value = '32'; State = 'Redirected' }
        ) {
            $result = Judge -GlobalFlag $Value

            $result.Unfinished.Count | Should -Be 1
            $result.Unfinished[0].Name | Should -Be 'the domain'
            $result.Unfinished[0].State | Should -Be $State
            $result.Unfinished[0].Value | Should -Be $Value
        }

        It 'does not judge a value that is no migration state' -ForEach @(
            @{ Value = '5' }, @{ Value = 'abc' }, @{ Value = '49' }
        ) {
            $result = Judge -GlobalFlag $Value

            $result.Unfinished.Count | Should -Be 0
            $result.Unassessed.Count | Should -Be 1
            $result.Unassessed[0].Value | Should -Be $Value
        }

        It 'passes with a note when the domain holds no state and no NTFRS member' -ForEach @(
            @{ Value = $null }, @{ Value = '' }, @{ Value = '0' }
        ) {
            $result = Judge -GlobalFlag $Value

            $result.Unfinished.Count | Should -Be 0
            $result.NoState | Should -BeTrue
        }

        It 'finds NTFRS member objects without a state unfinished' -ForEach @(
            @{ Value = $null }, @{ Value = '0' }
        ) {
            $result = Judge -GlobalFlag $Value -Frs 3

            $result.Unfinished.Count | Should -Be 1
            $result.Unfinished[0].State | Should -Match 'NTFRS'
            $result.Unfinished[0].Value | Should -Be ([string]$Value)
            $result.NoState | Should -BeFalse
        }

        It 'does not let leftover NTFRS members fail an Eliminated domain' {
            (Judge -GlobalFlag '48' -Frs 2).Unfinished.Count | Should -Be 0
        }
    }

    Context 'local state of a controller' {
        It 'finds a controller in the <State> state (<Value>)' -ForEach @(
            @{ Value = '16'; State = 'Prepared' }
            @{ Value = '32'; State = 'Redirected' }
            @{ Value = '64'; State = 'Preparing' }
            @{ Value = '80'; State = 'Waiting for initial sync' }
            @{ Value = '96'; State = 'Redirecting' }
            @{ Value = '112'; State = 'Eliminating' }
            @{ Value = '128'; State = 'Undo redirecting' }
            @{ Value = '144'; State = 'Undo preparing' }
        ) {
            $result = Judge -GlobalFlag '48' -Local @(Get-LocalFixture -Name 'DC2' -Value $Value)

            $result.Unfinished.Count | Should -Be 1
            $result.Unfinished[0].Name | Should -Be 'DC2'
            $result.Unfinished[0].State | Should -Be $State
        }

        It 'ignores a controller that is Eliminated, shows 0 or shows no value' -ForEach @(
            @{ Value = '48' }, @{ Value = '0' }, @{ Value = $null }
        ) {
            $result = Judge -GlobalFlag '48' -Local @(Get-LocalFixture -Value $Value)

            $result.Unfinished.Count | Should -Be 0
            $result.Unassessed.Count | Should -Be 0
        }

        It 'does not judge a local value that is no migration state' {
            $result = Judge -GlobalFlag '48' -Local @(Get-LocalFixture -Name 'DC9' -Value 'x')

            $result.Unfinished.Count | Should -Be 0
            $result.Unassessed.Count | Should -Be 1
            $result.Unassessed[0].Name | Should -Be 'DC9'
        }

        It 'reports the domain and the controller together' {
            $result = Judge -GlobalFlag '16' -Local @(Get-LocalFixture -Name 'DC2' -Value '16')

            $result.Unfinished.Count | Should -Be 2
        }
    }
}
