BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Account {
        param(
            [AllowNull()] [object[]] $User,
            [AllowNull()] [object[]] $Computer
        )
        InModuleScope Maester -Parameters @{ User = $User; Computer = $Computer } {
            Get-MtAnssiAdPreauthDisabledAccount -User $User -Computer $Computer
        }
    }

    function New-User {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param([string] $Name = 'user', [AllowNull()] [object] $NoPreAuth = $false)
        [PSCustomObject]@{
            SamAccountName        = $Name
            DistinguishedName     = "CN=$Name,CN=Users,DC=contoso,DC=com"
            Enabled               = $true
            DoesNotRequirePreAuth = $NoPreAuth
            PasswordLastSet       = $null
            LastLogonDate         = $null
        }
    }

    function New-Computer {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param([string] $Name = 'PC1$', [AllowNull()] [object] $Uac = 4096)
        [PSCustomObject]@{
            SamAccountName     = $Name
            DistinguishedName  = "CN=$Name,CN=Computers,DC=contoso,DC=com"
            Enabled            = $false
            UserAccountControl = $Uac
            PasswordLastSet    = $null
            LastLogonDate      = $null
        }
    }
}

Describe 'Get-MtAnssiAdPreauthDisabledAccount' {
    It 'returns a user without preauthentication as assessed' {
        $found = @(Get-Account -User @(New-User -Name 'roast' -NoPreAuth $true) -Computer @())

        $found.Count | Should -Be 1
        $found[0].Type | Should -Be 'User'
        $found[0].Name | Should -Be 'roast'
        $found[0].Enabled | Should -BeTrue
        $found[0].DistinguishedName | Should -Match '^CN=roast,'
        $found[0].Assessed | Should -BeTrue
    }

    It 'returns a computer with DONT_REQ_PREAUTH (0x400000) as assessed' {
        # A literal such as 0x401020 bound to [object] keeps its text, which is not a number.
        # 4198432 is 0x401020: DONT_REQ_PREAUTH, WORKSTATION_TRUST_ACCOUNT and PASSWD_NOTREQD.
        $found = @(Get-Account -User @() -Computer @(New-Computer -Name 'PRE$' -Uac 4198432))

        $found.Count | Should -Be 1
        $found[0].Type | Should -Be 'Computer'
        $found[0].Name | Should -Be 'PRE$'
        $found[0].Enabled | Should -BeFalse
        $found[0].Assessed | Should -BeTrue
    }

    It 'leaves out the accounts that require preauthentication' {
        $found = @(Get-Account -User @(New-User) -Computer @(New-Computer -Uac 4096))

        $found.Count | Should -Be 0
    }

    It 'returns a user whose flag was not read as not assessed (<Name>)' -ForEach @(
        @{ Name = 'null flag'; Remove = $false }
        @{ Name = 'no property'; Remove = $true }
    ) {
        $user = New-User -NoPreAuth $null
        if ($Remove) { $user.PSObject.Properties.Remove('DoesNotRequirePreAuth') }

        $found = @(Get-Account -User @($user) -Computer @())

        $found.Count | Should -Be 1
        $found[0].Assessed | Should -BeFalse
    }

    It 'returns a computer whose flags were not read as not assessed (<Uac>)' -ForEach @(
        @{ Uac = 0 }
        @{ Uac = $null }
        @{ Uac = 'x' }
    ) {
        $found = @(Get-Account -User @() -Computer @(New-Computer -Uac $Uac))

        $found.Count | Should -Be 1
        $found[0].Type | Should -Be 'Computer'
        $found[0].Assessed | Should -BeFalse
    }

    It 'returns a null entry of either list as not assessed' {
        $found = @(Get-Account -User @($null, (New-User)) -Computer @($null, (New-Computer)))

        $found.Count | Should -Be 2
        @($found | Where-Object Assessed -EQ $false).Count | Should -Be 2
    }

    It 'returns nothing for no accounts' {
        @(Get-Account -User $null -Computer $null).Count | Should -Be 0
        @(Get-Account -User @() -Computer @()).Count | Should -Be 0
    }
}
