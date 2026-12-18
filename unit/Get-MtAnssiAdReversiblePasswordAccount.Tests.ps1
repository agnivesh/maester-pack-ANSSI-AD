BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Account {
        param(
            [AllowNull()] [object[]] $User,
            [AllowNull()] [object[]] $Computer
        )
        InModuleScope Maester -Parameters @{ User = $User; Computer = $Computer } {
            Get-MtAnssiAdReversiblePasswordAccount -User $User -Computer $Computer
        }
    }

    # Decimal values: a hexadecimal literal bound to [object] keeps its text.
    # 512 is NORMAL_ACCOUNT, 640 adds ENCRYPTED_TEXT_PWD_ALLOWED (0x80).
    # 4096 is WORKSTATION_TRUST_ACCOUNT, 4224 adds ENCRYPTED_TEXT_PWD_ALLOWED.
    function New-Account {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param([string] $Name = 'account', [AllowNull()] [object] $Uac = 512)
        [PSCustomObject]@{
            SamAccountName     = $Name
            DistinguishedName  = "CN=$Name,CN=Users,DC=contoso,DC=com"
            Enabled            = $true
            UserAccountControl = $Uac
            PasswordLastSet    = $null
            LastLogonDate      = $null
        }
    }
}

Describe 'Get-MtAnssiAdReversiblePasswordAccount' {
    It 'returns a user with ENCRYPTED_TEXT_PWD_ALLOWED as assessed' {
        $found = @(Get-Account -User @(New-Account -Name 'rev' -Uac 640) -Computer @())

        $found.Count | Should -Be 1
        $found[0].Type | Should -Be 'User'
        $found[0].Name | Should -Be 'rev'
        $found[0].Enabled | Should -BeTrue
        $found[0].DistinguishedName | Should -Match '^CN=rev,'
        $found[0].Assessed | Should -BeTrue
    }

    It 'returns a computer with ENCRYPTED_TEXT_PWD_ALLOWED as assessed' {
        $found = @(Get-Account -User @() -Computer @(New-Account -Name 'PC$' -Uac 4224))

        $found.Count | Should -Be 1
        $found[0].Type | Should -Be 'Computer'
        $found[0].Assessed | Should -BeTrue
    }

    It 'finds the flag together with other flags' {
        # 66048 is NORMAL_ACCOUNT, DONT_EXPIRE_PASSWORD and ENCRYPTED_TEXT_PWD_ALLOWED.
        $found = @(Get-Account -User @(New-Account -Uac 66176) -Computer @())

        $found.Count | Should -Be 1
        $found[0].Assessed | Should -BeTrue
    }

    It 'leaves out the accounts without the flag, enabled or not' {
        $disabled = New-Account -Uac 514
        $disabled.Enabled = $false

        $found = @(Get-Account -User @((New-Account), $disabled) `
                -Computer @(New-Account -Uac 4096))

        $found.Count | Should -Be 0
    }

    It 'returns an account whose flags were not read as not assessed (<Uac>)' -ForEach @(
        @{ Uac = 0 }
        @{ Uac = $null }
        @{ Uac = 'x' }
        @{ Uac = -1 }
    ) {
        $found = @(Get-Account -User @(New-Account -Uac $Uac) `
                -Computer @(New-Account -Name 'PC$' -Uac $Uac))

        $found.Count | Should -Be 2
        @($found | Where-Object Assessed -EQ $false).Count | Should -Be 2
    }

    It 'returns an account without the property as not assessed' {
        $user = New-Account
        $user.PSObject.Properties.Remove('UserAccountControl')

        $found = @(Get-Account -User @($user) -Computer @())

        $found.Count | Should -Be 1
        $found[0].Assessed | Should -BeFalse
    }

    It 'returns a null entry of either list as not assessed' {
        $found = @(Get-Account -User @($null, (New-Account)) -Computer @($null, (New-Account)))

        $found.Count | Should -Be 2
        @($found | Where-Object Assessed -EQ $false).Count | Should -Be 2
    }

    It 'returns nothing for no accounts' {
        @(Get-Account -User $null -Computer $null).Count | Should -Be 0
        @(Get-Account -User @() -Computer @()).Count | Should -Be 0
    }
}
