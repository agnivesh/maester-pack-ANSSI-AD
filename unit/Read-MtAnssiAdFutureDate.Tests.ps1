BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:limit = [datetime]::new(2026, 12, 18, 12, 45, 0, [DateTimeKind]::Utc)

    function New-State {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param([string] $Configuration = 'CN=Configuration,DC=contoso,DC=com')
        [PSCustomObject]@{
            RootDSE          = [PSCustomObject]@{
                DefaultNamingContext       = 'DC=contoso,DC=com'
                ConfigurationNamingContext = $Configuration
                SchemaNamingContext        = 'CN=Schema,CN=Configuration,DC=contoso,DC=com'
            }
            ProtocolEvidence = [PSCustomObject]@{ ResolvedServer = 'dc1.contoso.com' }
        }
    }

    function Read-Future {
        param([object] $State = (New-State))
        InModuleScope Maester -Parameters @{ State = $State; Limit = $script:limit } {
            Read-MtAnssiAdFutureDate -State $State -Limit $Limit -SafeIdentity 'CONTOSO\\reader'
        }
    }

    function New-Row {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param([string] $Changed = '20270101000000.0Z')
        [PSCustomObject]@{
            DistinguishedName = 'CN=ghost,CN=Users,DC=contoso,DC=com'
            Attribute         = @{ whenCreated = @('20261001000000.0Z'); whenChanged = @($Changed) }
        }
    }
}

Describe 'Read-MtAnssiAdFutureDate' {
    It 'searches the three partitions with a filter one second after the limit' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { @() }

        $read = Read-Future

        @($read.Object).Count | Should -Be 0
        @($read.Gap).Count | Should -Be 0
        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 3 -Exactly -ParameterFilter {
            $Filter -eq '(|(whenCreated>=20261218124501.0Z)(whenChanged>=20261218124501.0Z))' -and
            $Attribute -contains 'whenChanged'
        }
    }

    It 'returns the objects of every partition' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { @(New-Row) }

        @((Read-Future).Object).Count | Should -Be 3
    }

    It 'does not return a date that is not after the limit' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith {
            @(New-Row -Changed '20261218124500.0Z') }

        @((Read-Future).Object).Count | Should -Be 0
    }

    It 'allows for the time that the searches took' {
        # The last search answers after 1.2 s, with an object changed while the searches ran.
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { @() }
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $SearchBase -like 'CN=Schema,*' } -MockWith {
            Start-Sleep -Milliseconds 1200
            @(New-Row -Changed '20261218124501.0Z')
        }

        @((Read-Future).Object).Count | Should -Be 0
    }

    It 'names a partition that could not be read, and goes on with the others' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { @(New-Row) }
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $SearchBase -like 'CN=Schema,*' } -MockWith { throw 'size limit exceeded' }

        $read = Read-Future

        @($read.Object).Count | Should -Be 2
        @($read.Gap).Count | Should -Be 1
        $read.Gap[0] | Should -Match 'CN=Schema'
        $read.Gap[0] | Should -Match 'size limit exceeded'
    }

    It 'names a partition that the root DSE did not return, without searching it' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { @() }

        $read = Read-Future -State (New-State -Configuration '')

        $read.Gap[0] | Should -Match 'configuration partition was not returned'
        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 2 -Exactly
    }

    It 'counts a date it cannot read' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith {
            @([PSCustomObject]@{
                    DistinguishedName = 'CN=odd,DC=contoso,DC=com'
                    Attribute         = @{ whenCreated = @('bad'); whenChanged = @('bad') } }) }

        $read = Read-Future

        @($read.Gap).Count | Should -Be 1
        $read.Gap[0] | Should -Match '3 object\(s\) returned a date the pack cannot read'
    }
}
