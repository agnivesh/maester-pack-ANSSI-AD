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
        param([AllowNull()] [object[]] $Computer, [AllowNull()] [object[]] $ServiceAccount = @(),
            [AllowNull()] [object[]] $Searched = $null)
        $parameters = @{ Computer = $Computer; ServiceAccount = $ServiceAccount
            Searched = $Searched }
        InModuleScope Maester -Parameters $parameters {
            param($Computer, $ServiceAccount, $Searched)
            Get-MtAnssiAdManagedServiceAccount -Computer $Computer -ServiceAccount $ServiceAccount `
                -Searched $Searched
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

    It 'returns a delegated managed service account as dMSA, not an ordinary computer' {
        $result = @(Get-Account -Computer @(
                (Get-ComputerFixture -Name 'PC1$')
                (Get-ComputerFixture -Name 'd1$' -Extra 'msDS-DelegatedManagedServiceAccount')
            ))

        $result.Count | Should -Be 1
        $result[0].Type | Should -BeExactly 'dMSA'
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

    Context 'accounts of the own search of the pack' {
        BeforeAll {
            function Get-Searched {
                param(
                    [string] $Name,
                    [string] $Type = 'MSA',
                    [AllowNull()] [object] $Enabled = $true,
                    [bool] $PasswordRead = $true,
                    [AllowNull()] [object] $Date = [datetime]'2026-03-01'
                )
                [PSCustomObject]@{
                    DistinguishedName = "CN=$Name,CN=Managed Service Accounts,DC=contoso,DC=com"
                    Name = $Name; Type = $Type; Enabled = $Enabled; PasswordRead = $PasswordRead
                    PasswordLastSet = $Date; LastLogonDate = $null
                }
            }
        }

        It 'returns an account that only the search found, with its own values' {
            $result = @(Get-Account -Computer @(Get-UnclassifiedFixture -Name 'PC1$') `
                    -Searched @(Get-Searched -Name 'm1$'))

            $result.Count | Should -Be 1
            $result[0].Name | Should -BeOfType [string]
            $result[0].Name | Should -Be 'm1$'
            $result[0].Type | Should -Be 'MSA'
            $result[0].Source | Should -Be 'Pack'
            $result[0].PasswordLastSet | Should -Be ([datetime]'2026-03-01')
            $result[0].PasswordRead | Should -Be $true
        }

        It 'takes the values of the computer entry for an account the search read without them' {
            $searched = Get-Searched -Name 'm1$' -Enabled $null -PasswordRead $false -Date $null
            $searched.DistinguishedName = 'CN=m1$,DC=contoso,DC=com'

            $result = @(Get-Account -Computer @(Get-UnclassifiedFixture -Name 'm1$') `
                    -Searched @($searched))

            $result.Count | Should -Be 1
            $result[0].Enabled | Should -Be $true
            $result[0].PasswordRead | Should -Be $true
            $result[0].PasswordLastSet | Should -Be ([datetime]'2026-01-02')
        }

        It 'prefers the search for the values it read' {
            $searched = Get-Searched -Name 'm1$' -Enabled $false -Date ([datetime]'2026-05-05')
            $searched.DistinguishedName = 'CN=m1$,DC=contoso,DC=com'

            $result = @(Get-Account -Computer @(Get-UnclassifiedFixture -Name 'm1$') `
                    -Searched @($searched))

            $result[0].Enabled | Should -Be $false
            $result[0].PasswordLastSet | Should -Be ([datetime]'2026-05-05')
        }

        It 'does not read the password date of an account that has no source for it' {
            $searched = Get-Searched -Name 'm1$' -PasswordRead $false -Date $null

            $result = @(Get-Account -Computer @() -Searched @($searched))

            $result[0].PasswordRead | Should -Be $false
        }

        It 'returns an account that is in both sources once, as Both' {
            $gmsa = Get-ComputerFixture -Name 'g1$' -Extra 'msDS-GroupManagedServiceAccount'
            $searched = Get-Searched -Name 'g1$' -Type 'gMSA'
            $searched.DistinguishedName = $gmsa.DistinguishedName

            $result = @(Get-Account -Computer @($gmsa) -Searched @($searched))

            $result.Count | Should -Be 1
            $result[0].Source | Should -Be 'Both'
            $result[0].Type | Should -Be 'gMSA'
        }

        It 'returns a listed gMSA that no computer entry matches, without a password date' {
            $result = @(Get-Account -Computer @(Get-UnclassifiedFixture -Name 'PC1$') `
                    -ServiceAccount @(New-ServiceAccount -Dn 'CN=g9$,DC=contoso,DC=com'))

            $result.Count | Should -Be 1
            $result[0].Source | Should -Be 'Maester'
            $result[0].PasswordRead | Should -Be $false
            $result[0].Enabled | Should -BeNullOrEmpty
        }

        It 'keeps the type that Maester knows when the search found no class' {
            $searched = Get-Searched -Name 'g1$' -Type 'Unknown'
            $searched.DistinguishedName = 'CN=g1$,DC=contoso,DC=com'

            $result = @(Get-Account -Computer @(Get-UnclassifiedFixture -Name 'g1$') `
                    -ServiceAccount @(New-ServiceAccount -Dn 'CN=g1$,DC=contoso,DC=com') `
                    -Searched @($searched))

            $result[0].Type | Should -Be 'gMSA'
        }
    }
}
