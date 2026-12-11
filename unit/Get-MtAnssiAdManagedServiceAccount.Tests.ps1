BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:base = @('top', 'person', 'organizationalPerson', 'user', 'computer')

    function Get-ComputerFixture {
        param([string] $Name = 'acct$', [AllowNull()] [string[]] $Extra = @())
        [PSCustomObject]@{
            DistinguishedName = "CN=$Name,CN=Managed Service Accounts,DC=contoso,DC=com"
            Name              = $Name
            Enabled           = $true
            PasswordLastSet   = [datetime]'2026-01-02'
            LastLogonDate     = [datetime]'2026-01-03'
            ObjectClass       = @($script:base) + @($Extra | Where-Object { $_ })
        }
    }

    function Get-Account {
        param([AllowNull()] [object[]] $Computer, [AllowNull()] [object[]] $ServiceAccount = @())
        $parameters = @{ Computer = $Computer; ServiceAccount = $ServiceAccount }
        InModuleScope Maester -Parameters $parameters {
            param($Computer, $ServiceAccount)
            Get-MtAnssiAdManagedServiceAccount -Computer $Computer -ServiceAccount $ServiceAccount
        }
    }

    function New-ServiceAccount {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param([AllowNull()] [string] $Dn)
        [PSCustomObject]@{ DistinguishedName = $Dn }
    }

    # A computer as Maester's collector returns it today: without its object classes.
    function Get-UnclassifiedFixture {
        param([string] $Name, [AllowNull()] [string] $Dn = "CN=$Name,DC=contoso,DC=com")
        [PSCustomObject]@{
            DistinguishedName = $Dn
            Name              = $Name
            Enabled           = $true
            PasswordLastSet   = [datetime]'2026-01-02'
            LastLogonDate     = $null
        }
    }
}

Describe 'Get-MtAnssiAdManagedServiceAccount' {
    It 'returns a group managed service account as gMSA' {
        $result = @(Get-Account -Computer @(
                Get-ComputerFixture -Extra 'msDS-GroupManagedServiceAccount'))

        $result.Count | Should -Be 1
        $result[0].Type | Should -BeExactly 'gMSA'
    }

    It 'returns a standalone managed service account as MSA' {
        $result = @(Get-Account -Computer @(
                Get-ComputerFixture -Extra 'msDS-ManagedServiceAccount'))

        $result[0].Type | Should -BeExactly 'MSA'
    }

    It 'does not return ordinary computers or delegated managed service accounts' {
        $result = @(Get-Account -Computer @(
                (Get-ComputerFixture -Name 'PC1$')
                (Get-ComputerFixture -Name 'd1$' -Extra 'msDS-DelegatedManagedServiceAccount')
            ))

        $result.Count | Should -Be 0
    }

    It 'recognizes an object class given as a single text, in any case' {
        $scalar = Get-ComputerFixture -Name 'g1$'
        $scalar.ObjectClass = 'msDS-GroupManagedServiceAccount'
        $lower = Get-ComputerFixture -Name 'm1$' -Extra 'msds-managedserviceaccount'

        $result = @(Get-Account -Computer @($scalar, $lower))

        $result.Type | Should -Be @('gMSA', 'MSA')
    }

    It 'passes an unknown enabled state and password date through unchanged' {
        $computer = Get-ComputerFixture -Extra 'msDS-GroupManagedServiceAccount'
        $computer.Enabled = $null
        $computer.PasswordLastSet = $null

        $result = @(Get-Account -Computer @($computer))

        $result.Count | Should -Be 1
        $result[0].Enabled | Should -Be $null
        $result[0].PasswordLastSet | Should -Be $null
    }

    It 'returns nothing for null or empty input' {
        @(Get-Account -Computer $null).Count | Should -Be 0
        @(Get-Account -Computer @()).Count | Should -Be 0
    }

    It 'skips a computer without object classes' {
        $computer = Get-ComputerFixture
        $computer.ObjectClass = $null

        @(Get-Account -Computer @($computer)).Count | Should -Be 0
    }

    It 'keeps the properties the date checks need' {
        $result = @(Get-Account -Computer @(
                Get-ComputerFixture -Name 'g1$' -Extra 'msDS-GroupManagedServiceAccount'))

        $result[0].Name | Should -Be 'g1$'
        $result[0].DistinguishedName |
            Should -Be 'CN=g1$,CN=Managed Service Accounts,DC=contoso,DC=com'
        $result[0].Enabled | Should -Be $true
        $result[0].PasswordLastSet | Should -Be ([datetime]'2026-01-02')
        $result[0].LastLogonDate | Should -Be ([datetime]'2026-01-03')
    }

    Context 'gMSAs listed in the ServiceAccounts category' {
        It 'returns a listed computer as gMSA when its object classes were not returned' {
            $result = @(Get-Account -Computer @(
                    (Get-UnclassifiedFixture -Name 'g1$')
                    (Get-UnclassifiedFixture -Name 'PC1$')
                ) -ServiceAccount @(New-ServiceAccount -Dn 'CN=g1$,DC=contoso,DC=com'))

            $result.Count | Should -Be 1
            $result[0].Name | Should -Be 'g1$'
            $result[0].Type | Should -BeExactly 'gMSA'
            $result[0].PasswordLastSet | Should -Be ([datetime]'2026-01-02')
        }

        It 'matches the distinguished name without regard to case' {
            $result = @(Get-Account -Computer @(Get-UnclassifiedFixture -Name 'g1$') `
                    -ServiceAccount @(New-ServiceAccount -Dn 'cn=G1$,dc=CONTOSO,dc=com'))

            $result.Count | Should -Be 1
        }

        It 'does not match a computer whose distinguished name was not returned' {
            $result = @(Get-Account -Computer @(Get-UnclassifiedFixture -Name 'pc$' -Dn '') `
                    -ServiceAccount @((New-ServiceAccount -Dn ''), $null))

            $result.Count | Should -Be 0
        }

        It 'returns a gMSA once when it is both listed and has its object classes' {
            $gmsa = Get-ComputerFixture -Name 'g1$' -Extra 'msDS-GroupManagedServiceAccount'
            $result = @(Get-Account -Computer @($gmsa) `
                    -ServiceAccount @(New-ServiceAccount -Dn $gmsa.DistinguishedName))

            $result.Count | Should -Be 1
            $result[0].Type | Should -BeExactly 'gMSA'
        }
    }

    It 'returns gMSAs and MSAs together in input order' {
        $result = @(Get-Account -Computer @(
                (Get-ComputerFixture -Name 'm1$' -Extra 'msDS-ManagedServiceAccount')
                (Get-ComputerFixture -Name 'PC1$')
                (Get-ComputerFixture -Name 'g1$' -Extra 'msDS-GroupManagedServiceAccount')
            ))

        ($result | ForEach-Object { $_.Name }) -join ',' | Should -Be 'm1$,g1$'
    }
}
