BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function New-Account {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param([string] $Name)
        [PSCustomObject]@{
            Name = $Name; DistinguishedName = "CN=$Name,CN=Users,DC=contoso,DC=com" }
    }

    function New-Row {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param([string] $Name, [string[]] $Value = @('0'))
        [PSCustomObject]@{
            DistinguishedName = "CN=$($Name.ToUpperInvariant()),CN=Users,DC=contoso,DC=com"
            Attribute         = @{ pwdLastSet = $Value }
        }
    }

    function Get-Gap {
        param([object[]] $Account)
        InModuleScope Maester -Parameters @{ Account = $Account } {
            Get-MtAnssiAdPasswordDateGap -Account $Account `
                -Evidence ([PSCustomObject]@{ ResolvedServer = 'dc1' }) `
                -SafeIdentity 'CONTOSO\\reader'
        }
    }
}

Describe 'Get-MtAnssiAdPasswordDateGap' {
    It 'does not search when every account has a date' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { @() }

        $gap = Get-Gap -Account @()

        $gap.NeverSet | Should -Be 0
        $gap.Unread | Should -Be 0
        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly
    }

    It 'counts an account that the directory shows with pwdLastSet 0, without regard to case' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { @(New-Row -Name 'guest') }

        $gap = Get-Gap -Account @((New-Account -Name 'Guest'), (New-Account -Name 'other'))

        $gap.NeverSet | Should -Be 1
        $gap.Unread | Should -Be 1
        $gap.Failure | Should -BeNullOrEmpty
        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly -ParameterFilter {
            $Filter -eq '(&(objectClass=user)(pwdLastSet=0))' -and $Attribute -contains 'pwdLastSet'
        }
    }

    It 'does not explain an account that Maester did not return, nor one the search does not show' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith {
            @(New-Row -Name 'unknownToMaester') }

        $gap = Get-Gap -Account @((New-Account -Name 'hidden'))

        $gap.NeverSet | Should -Be 0
        $gap.Unread | Should -Be 1
    }

    It 'does not count a row whose pwdLastSet is not 0 (<Value>)' -ForEach @(
        @{ Value = @('133000000000000000') }
        @{ Value = @('x') }
        @{ Value = @() }
        @{ Value = @('0', '0') }
    ) {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith {
            @(New-Row -Name 'a' -Value $Value) }

        $gap = Get-Gap -Account @((New-Account -Name 'a'))

        $gap.NeverSet | Should -Be 0
        $gap.Unread | Should -Be 1
    }

    It 'leaves every account unread, with the error and the identity, when the search fails' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'LDAP down' }

        $gap = Get-Gap -Account @((New-Account -Name 'a'), (New-Account -Name 'b'))

        $gap.NeverSet | Should -Be 0
        $gap.Unread | Should -Be 2
        $gap.Failure | Should -Match 'LDAP down'
        $gap.Failure | Should -Match 'reader'
    }
}
