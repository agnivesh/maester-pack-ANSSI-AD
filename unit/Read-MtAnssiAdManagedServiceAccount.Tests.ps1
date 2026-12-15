BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:evidence = [PSCustomObject]@{
        ResolvedServer = 'dc1.contoso.com'; TlsMode = 'Ldaps'
        SkipCertificateCheck = $false; DefaultNamingContext = 'DC=contoso,DC=com'
    }
    $script:state = [PSCustomObject]@{
        ProtocolEvidence = $script:evidence
        RootDSE          = [PSCustomObject]@{ DefaultNamingContext = 'DC=contoso,DC=com' }
    }

    function Get-Row {
        param(
            [string] $Name,
            [string[]] $Class = @('top', 'computer', 'msDS-ManagedServiceAccount')
        )
        $values = @{ sAMAccountName = @("$Name$"); userAccountControl = @('4096') }
        if ($Class) { $values['objectClass'] = $Class }
        [PSCustomObject]@{
            DistinguishedName = "CN=$Name,CN=Managed Service Accounts,DC=contoso,DC=com"
            Attribute         = $values
        }
    }

    function Read-Account {
        param([object] $State = $script:state)
        InModuleScope Maester -Parameters @{ State = $State } {
            param($State)
            Read-MtAnssiAdManagedServiceAccount -State $State
        }
    }
}

Describe 'Read-MtAnssiAdManagedServiceAccount' {
    BeforeEach {
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\scanner' }
    }

    It 'searches the domain for the three classes and for what only they carry' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { @() }

        $null = Read-Account

        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly -ParameterFilter {
            $SearchBase -eq 'DC=contoso,DC=com' -and
            $Filter -match 'objectClass=msDS-GroupManagedServiceAccount' -and
            $Filter -match 'objectClass=msDS-ManagedServiceAccount' -and
            $Filter -match 'objectClass=msDS-DelegatedManagedServiceAccount' -and
            $Filter -match 'msDS-ManagedPasswordInterval=\*' -and
            $Filter -match 'msDS-HostServiceAccountBL=\*' -and
            $Attribute -contains 'objectClass' -and $Attribute -contains 'pwdLastSet'
        }
    }

    It 'returns the accounts, also one that hides its class' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith {
            @((Get-Row -Name 'm1'), (Get-Row -Name 'h1' -Class @()))
        }

        $read = Read-Account

        $read.Reason | Should -BeNullOrEmpty
        @($read.Account.Name) | Should -Be @('m1$', 'h1$')
        @($read.Account.Type) | Should -Be @('MSA', 'Unknown')
        $read.Note | Should -Match 'scanner'
    }

    It 'returns no account and no reason when the domain holds none' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { @() }

        $read = Read-Account

        $read.Reason | Should -BeNullOrEmpty
        @($read.Account).Count | Should -Be 0
    }

    It 'leaves out an object of another class' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith {
            @((Get-Row -Name 'odd' -Class @('top', 'contact')))
        }

        @((Read-Account).Account).Count | Should -Be 0
    }

    It 'gives a reason when the search fails' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'bind failed' }

        $read = Read-Account

        $read.Reason | Should -Match 'bind failed'
        $read.Account | Should -BeNullOrEmpty
    }

    It 'gives a reason when Maester returned no connection details' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester

        $read = Read-Account -State ([PSCustomObject]@{ ProtocolEvidence = $null; RootDSE = $null })

        $read.Reason | Should -Not -BeNullOrEmpty
        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly
    }
}
