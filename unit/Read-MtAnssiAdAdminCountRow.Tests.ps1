BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function New-Row {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param([string] $Name, [string] $AdminCount)
        [PSCustomObject]@{
            DistinguishedName = "CN=$Name,CN=Users,DC=contoso,DC=com"
            Attribute         = @{ adminCount = @($AdminCount) }
        }
    }

    function Read-Row {
        InModuleScope Maester {
            Read-MtAnssiAdAdminCountRow -Evidence ([PSCustomObject]@{ ResolvedServer = 'dc1' }) `
                -SafeIdentity 'CONTOSO\\reader'
        }
    }
}

Describe 'Read-MtAnssiAdAdminCountRow' {
    It 'returns the rows, and tells that an account has adminCount 1' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith {
            @((New-Row -Name 'a' -AdminCount '1'), (New-Row -Name 'b' -AdminCount '0')) }

        $read = Read-Row

        @($read.Row).Count | Should -Be 2
        $read.HasOne | Should -BeTrue
        $read.Reason | Should -BeNullOrEmpty
        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly -ParameterFilter {
            $Filter -eq '(&(objectClass=user)(adminCount=*))' -and
            $Attribute -contains 'userAccountControl' -and $Attribute -contains 'objectClass'
        }
    }

    It 'tells that no account has adminCount 1' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith {
            @(New-Row -Name 'b' -AdminCount '0') }

        (Read-Row).HasOne | Should -BeFalse
    }

    It 'gives a reason with the error and the identity when the search fails' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'LDAP down' }

        $read = Read-Row

        $read.Reason | Should -Match 'LDAP down'
        $read.Reason | Should -Match 'reader'
        @($read.Row).Count | Should -Be 0
        $read.HasOne | Should -BeFalse
    }
}
