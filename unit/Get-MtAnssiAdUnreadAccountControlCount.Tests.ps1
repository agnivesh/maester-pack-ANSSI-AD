BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Count {
        param([AllowNull()] [object[]] $Account)
        InModuleScope Maester -Parameters @{ Account = $Account } {
            Get-MtAnssiAdUnreadAccountControlCount -Account $Account
        }
    }

    function New-Account {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param([AllowNull()] [object] $Uac)
        [PSCustomObject]@{ Name = 'PC1'; UserAccountControl = $Uac }
    }
}

Describe 'Get-MtAnssiAdUnreadAccountControlCount' {
    It 'counts the accounts whose value is missing, zero or not a number' {
        $accounts = @(
            New-Account -Uac 4096
            New-Account -Uac '532480'
            New-Account -Uac 0
            New-Account -Uac $null
            New-Account -Uac 'x'
            [PSCustomObject]@{ Name = 'no property' }
        )

        Get-Count -Account $accounts | Should -Be 4
    }

    It 'does not count null entries' {
        Get-Count -Account @($null, (New-Account -Uac 4096)) | Should -Be 0
    }

    It 'returns 0 for no accounts' {
        Get-Count -Account $null | Should -Be 0
        Get-Count -Account @() | Should -Be 0
    }
}
