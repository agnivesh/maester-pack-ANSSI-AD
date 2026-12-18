BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Doubt {
        param([int] $Unassessed = 0, [bool] $HasOne = $true, [string] $ListObjectGap = '')
        InModuleScope Maester -Parameters @{
            Split = [PSCustomObject]@{ Unassessed = $Unassessed }; HasOne = $HasOne
            Privileged = [PSCustomObject]@{ ListObjectGap = $ListObjectGap }
        } {
            Get-MtAnssiAdAdminCountDoubt -Split $Split -HasOne $HasOne -Privileged $Privileged
        }
    }
}

Describe 'Get-MtAnssiAdAdminCountDoubt' {
    It 'is false when nothing is in doubt' {
        Get-Doubt | Should -BeFalse
    }

    It 'is true when an account could not be assessed' {
        Get-Doubt -Unassessed 1 | Should -BeTrue
    }

    It 'is true when no account returned adminCount 1' {
        Get-Doubt -HasOne $false | Should -BeTrue
    }

    It 'is true when List Object mode may hide an account' {
        Get-Doubt -ListObjectGap 'List Object mode may be on.' | Should -BeTrue
    }
}
