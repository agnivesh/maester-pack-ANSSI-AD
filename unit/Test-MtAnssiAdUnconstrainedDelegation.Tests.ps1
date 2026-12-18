BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    # A native test is not part of the module: define its function in the module scope so that
    # the mocks of the internal helpers apply, and call it through a proxy of the same name.
    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.011.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdUnconstrainedDelegation {
        InModuleScope Maester { Test-MtAnssiAdUnconstrainedDelegation }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }

    function Get-UserFixture {
        param(
            [string] $Name = 'svc1',
            [AllowNull()] [Nullable[bool]] $Trusted = $true,
            [AllowNull()] [Nullable[bool]] $Enabled = $true
        )
        [PSCustomObject]@{
            DistinguishedName    = "CN=$Name,CN=Users,DC=contoso,DC=com"
            SamAccountName       = $Name
            Enabled              = $Enabled
            TrustedForDelegation = $Trusted
            LastLogonDate        = (Get-Date).ToUniversalTime().AddDays(-3)
        }
    }

    function Get-ComputerFixture {
        param(
            [string] $Name = 'SRV1',
            [int] $PrimaryGroupId = 515,
            [int] $Uac = 0x81000,
            [AllowNull()] [Nullable[bool]] $Trusted = $true,
            [AllowNull()] [Nullable[bool]] $Enabled = $true,
            [AllowNull()] [Nullable[datetime]] $LastLogon = $null,
            [string] $Domain = 'DC=contoso,DC=com'
        )
        [PSCustomObject]@{
            DistinguishedName    = "CN=$Name,CN=Computers,$Domain"
            SamAccountName       = "$Name$"
            OperatingSystem      = 'Windows Server 2022 Standard'
            PrimaryGroupId       = $PrimaryGroupId
            UserAccountControl   = $Uac
            Enabled              = $Enabled
            TrustedForDelegation = $Trusted
            LastLogonDate        = $LastLogon
        }
    }

    function Get-ControllerFixture {
        param([string] $Name = 'DC1')
        Get-ComputerFixture -Name $Name -PrimaryGroupId 516 -Uac 532480
    }

    function Get-EntryFixture {
        param(
            [string] $Name = 'DC1',
            [string] $Domain = 'DC=contoso,DC=com',
            [bool] $IsReadOnly = $false
        )
        [PSCustomObject]@{
            ServerReference = "CN=$Name,CN=Computers,$Domain"
            IsReadOnly      = $IsReadOnly
        }
    }

    # A domain always holds users, computers and domain controller entries: by default the state
    # holds a user that is not trusted, a domain controller and its entry.
    function Use-Ad {
        param(
            [AllowNull()] [object[]] $User = @(Get-UserFixture -Name 'plain' -Trusted $false),
            [AllowNull()] [object[]] $Computer = @(),
            [AllowNull()] [object[]] $Entry = @(Get-EntryFixture)
        )
        $state = [PSCustomObject]@{
            Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
            Users             = $User
            Computers         = @(Get-ControllerFixture) + $Computer
            DomainControllers = $Entry
        }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdUnconstrainedDelegation' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
    }

    Context 'verdict' {
        It 'passes when only domain controllers are trusted for delegation' {
            Use-Ad -Computer @(Get-ComputerFixture -Name 'SRV1' -Trusted $false)

            Test-MtAnssiAdUnconstrainedDelegation | Should -Be $true
        }

        It 'fails when a user account is trusted for delegation' {
            Use-Ad -User @(Get-UserFixture)

            Test-MtAnssiAdUnconstrainedDelegation | Should -Be $false
        }

        It 'fails when a member server is trusted for delegation' {
            Use-Ad -Computer @(Get-ComputerFixture)

            Test-MtAnssiAdUnconstrainedDelegation | Should -Be $false
        }

        It 'fails for a read-only domain controller trusted for delegation' {
            Use-Ad -Computer @(
                Get-ComputerFixture -Name 'RO1' -PrimaryGroupId 521 -Uac (83890176 + 0x80000)
            ) -Entry @(Get-EntryFixture; Get-EntryFixture -Name 'RO1' -IsReadOnly $true)

            Test-MtAnssiAdUnconstrainedDelegation | Should -Be $false
        }

        It 'fails for a computer in the Domain Controllers group without an entry' {
            Use-Ad -Computer @(Get-ComputerFixture -Name 'FAKE' -PrimaryGroupId 516 -Uac 532480)

            Test-MtAnssiAdUnconstrainedDelegation | Should -Be $false
        }

        It 'fails when a disabled account is trusted for delegation' {
            Use-Ad -User @(Get-UserFixture -Enabled $false)

            Test-MtAnssiAdUnconstrainedDelegation | Should -Be $false
        }

        It 'fails when an account whose enabled state was not read is trusted for delegation' {
            Use-Ad -Computer @(Get-ComputerFixture -Enabled $null)

            Test-MtAnssiAdUnconstrainedDelegation | Should -Be $false
        }
    }

    Context 'accounts that cannot be assessed' {
        It 'is skipped, with the count, when the delegation of a <Label> was not read' -ForEach @(
            @{ Label = 'enabled account'; Enabled = $true }
            @{ Label = 'disabled account'; Enabled = $false }
            @{ Label = 'account of unknown state'; Enabled = $null }
        ) {
            Use-Ad -User @(
                Get-UserFixture -Name 'plain' -Trusted $false
                Get-UserFixture -Name 'unread' -Enabled $Enabled -Trusted $null
            )

            Test-MtAnssiAdUnconstrainedDelegation | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^1 of 3 user and computer accounts could not be' -and
                $SkippedCustomReason -match 'their delegation flag was not read\.$'
            }
        }

        It 'fails, with the count, when another account is trusted anyway' {
            Use-Ad -User @(Get-UserFixture -Name 'unread' -Enabled $null -Trusted $null) `
                -Computer @(Get-ComputerFixture)

            Test-MtAnssiAdUnconstrainedDelegation | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^1 accounts that are not domain controllers' -and
                $Result -match '1 of 3 user and computer accounts could not be assessed'
            }
        }
    }

    Context 'result text' {
        It 'says no account is trusted when the test passes' {
            Use-Ad -Computer @(Get-ComputerFixture -Trusted $false)

            $null = Test-MtAnssiAdUnconstrainedDelegation

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^No account other than a domain controller is trusted '
            }
        }

        It 'lists the accounts with type, state, system and last logon, computers first' {
            Use-Ad -User @(Get-UserFixture -Name 'asvc') -Computer @(
                Get-ComputerFixture -Name 'ZSRV' -LastLogon ([datetime]'2026-09-01')
            )

            $null = Test-MtAnssiAdUnconstrainedDelegation

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^2 accounts that are not domain controllers' -and
                $Result -match '(?s)Computer \| ZSRV\$ \| True \| ' +
                'Windows Server 2022 Standard \| 2026-09-01 \|.*' +
                'User \| asvc \| True \| +\| \d{4}-\d{2}-\d{2} \|' -and
                $Result -notmatch 'DC1'
            }
        }

        It 'shows the domain of each account, read from its distinguished name' {
            Use-Ad -Computer @(
                Get-ComputerFixture -Name 'CSRV' -Domain 'DC=child,DC=contoso,DC=com'
            )

            $null = Test-MtAnssiAdUnconstrainedDelegation

            Should -Invoke @detail -ParameterFilter {
                $Result -match '\| child\.contoso\.com \| Computer \| CSRV\$ \|'
            }
        }

        It 'shows the enabled state <Shown> of an account' -ForEach @(
            @{ Enabled = $false; Shown = 'False' }
            @{ Enabled = $null; Shown = 'Unknown' }
        ) {
            Use-Ad -Computer @(Get-ComputerFixture -Name 'SRV1' -Enabled $Enabled)

            $null = Test-MtAnssiAdUnconstrainedDelegation

            $filter = [scriptblock]::Create(
                "`$Result -match '\| Computer \| SRV1\`$ \| $Shown \| Windows Server'")
            Should -Invoke @detail -ParameterFilter $filter
        }

        It 'shows Never for an account that never logged on' {
            Use-Ad -Computer @(Get-ComputerFixture -Name 'SRV1')

            $null = Test-MtAnssiAdUnconstrainedDelegation

            Should -Invoke @detail -ParameterFilter { $Result -match 'SRV1\$ \| .* \| Never \|' }
        }

        It 'escapes markdown in the account name' {
            $evil = '[click](https://evil.example)|x'
            Use-Ad -User @(Get-UserFixture -Name $evil)

            $null = Test-MtAnssiAdUnconstrainedDelegation

            Should -Invoke @detail -ParameterFilter {
                $Result -notmatch [regex]::Escape('[click](https://evil.example)') -and
                $Result -notmatch [regex]::Escape('evil.example)|x')
            }
        }
    }

    Context 'data requested' {
        It 'reads the Users, Computers and DomainControllers categories' {
            Use-Ad

            $null = Test-MtAnssiAdUnconstrainedDelegation

            Should -Invoke Get-MtADDomainState -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                @($Categories).Count -eq 4 -and
                $Categories -contains 'Configuration' -and
                $Categories -contains 'Users' -and
                $Categories -contains 'Computers' -and $Categories -contains 'DomainControllers'
            }
        }
    }

    Context 'test cannot run' {
        It 'is skipped when <Label>' -ForEach @(
            @{ Label = 'no user was returned'; Collection = 'Users'; Users = @() }
            @{ Label = 'only null users were returned'; Collection = 'Users'; Users = @($null) }
            @{ Label = 'no entry was returned'; Collection = 'DomainControllers'; Entries = @() }
        ) {
            $arguments = @{}
            if ($null -ne $Users) { $arguments['User'] = $Users }
            if ($null -ne $Entries) { $arguments['Entry'] = $Entries }
            Use-Ad @arguments

            Test-MtAnssiAdUnconstrainedDelegation | Should -Be $null

            $filter = [scriptblock]::Create(
                "`$SkippedBecause -eq 'Custom' -and `$SkippedCustomReason -match '^No $Collection'")
            Should -Invoke @detail -ParameterFilter $filter
        }

        It 'is skipped when no computer was returned' {
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Users             = @(Get-UserFixture)
                Computers         = @()
                DomainControllers = @(Get-EntryFixture)
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUnconstrainedDelegation | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match '^No Computers'
            }
        }

        It 'is skipped, not thrown, when Maester returns no state' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { $null }

            Test-MtAnssiAdUnconstrainedDelegation | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'Users, Computers, DomainControllers not returned'
            }
        }

        It 'lets the exception reach the engine when reading the AD state fails' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { throw 'LDAP bind failed' }

            { Test-MtAnssiAdUnconstrainedDelegation } | Should -Throw 'LDAP bind failed'

        }
    }

    It 'is skipped when the <Collection> collection was not returned, others being read' -ForEach @(
        @{ Collection = 'Users' }
        @{ Collection = 'Computers' }
        @{ Collection = 'DomainControllers' }
    ) {
        $props = [ordered]@{
            Users             = @(Get-UserFixture)
            Computers         = @(Get-ComputerFixture)
            DomainControllers = @(Get-EntryFixture)
        }
        $props[$Collection] = $null
        $state = [PSCustomObject]$props
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

        Test-MtAnssiAdUnconstrainedDelegation | Should -Be $null

        $filter = [scriptblock]::Create(
            "`$SkippedBecause -eq 'Custom' -and `$SkippedCustomReason -match '$Collection'")
        Should -Invoke @detail -ParameterFilter $filter
    }
}
