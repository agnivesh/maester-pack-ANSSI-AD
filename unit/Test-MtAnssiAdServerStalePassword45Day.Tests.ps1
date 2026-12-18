BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    # A native test is not part of the module: define its function in the module scope so that
    # the mocks of the internal helpers apply, and call it through a proxy of the same name.
    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.060.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdServerStalePassword45Day {
        InModuleScope Maester { Test-MtAnssiAdServerStalePassword45Day }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }

    function Get-ComputerFixture {
        param(
            [string] $Name = 'SRV1',
            [string] $OperatingSystem = 'Windows Server 2022 Standard',
            [string[]] $ServicePrincipalName = @(),
            [int] $PrimaryGroupId = 515,
            [AllowNull()] [Nullable[int]] $PasswordDaysAgo = 10,
            [AllowNull()] [Nullable[bool]] $Enabled = $true
        )
        $passwordLastSet = $null
        if ($null -ne $PasswordDaysAgo) {
            $passwordLastSet = (Get-Date).ToUniversalTime().AddDays(-$PasswordDaysAgo)
        }
        [PSCustomObject]@{
            DistinguishedName    = "CN=$Name,CN=Computers,DC=contoso,DC=com"
            Name                 = $Name
            OperatingSystem      = $OperatingSystem
            ServicePrincipalName = $ServicePrincipalName
            PrimaryGroupId       = $PrimaryGroupId
            Enabled              = $Enabled
            PasswordLastSet      = $passwordLastSet
        }
    }

    function Use-Ad {
        param(
            [AllowNull()] [object[]] $Computer,
            [AllowNull()] [object[]] $DomainController = @()
        )
        $state = [PSCustomObject]@{
            Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
            Computers = $Computer; DomainControllers = $DomainController
        }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdServerStalePassword45Day' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
    }

    Context 'age of the password' {
        It '<Name>' -ForEach @(
            @{ Name = 'passes with the default change of 30 days'; DaysAgo = 30; Expected = $true }
            @{ Name = 'passes just under 45 days'; DaysAgo = 44; Expected = $true }
            @{ Name = 'fails just over 45 days'; DaysAgo = 46; Expected = $false }
            @{ Name = 'fails after a year'; DaysAgo = 365; Expected = $false }
            @{ Name = 'fails when the password was never set'; DaysAgo = $null; Expected = $false }
        ) {
            Use-Ad -Computer @(Get-ComputerFixture -PasswordDaysAgo $DaysAgo)

            Test-MtAnssiAdServerStalePassword45Day | Should -Be $Expected
        }

        It 'fails when one of several servers is stale' {
            Use-Ad -Computer @(
                Get-ComputerFixture -Name 'A'
                Get-ComputerFixture -Name 'B' -PasswordDaysAgo 90
                Get-ComputerFixture -Name 'C'
            )

            Test-MtAnssiAdServerStalePassword45Day | Should -Be $false
        }

        It 'ignores workstations' {
            Use-Ad -Computer @(
                Get-ComputerFixture
                Get-ComputerFixture -Name 'PC1' -OperatingSystem 'Windows 11 Pro' `
                    -PasswordDaysAgo 400
            )

            Test-MtAnssiAdServerStalePassword45Day | Should -Be $true
        }

        It 'ignores a domain controller known only from its DomainControllers entry' {
            Use-Ad -Computer @(
                Get-ComputerFixture
                Get-ComputerFixture -Name 'DC2' -PasswordDaysAgo 500
            ) -DomainController @(
                [PSCustomObject]@{ ServerReference = 'CN=DC2,CN=Computers,DC=contoso,DC=com' }
            )

            Test-MtAnssiAdServerStalePassword45Day | Should -Be $true
        }

        It 'ignores domain controllers' {
            Use-Ad -Computer @(
                Get-ComputerFixture
                Get-ComputerFixture -Name 'DC1' -PrimaryGroupId 516 -PasswordDaysAgo 400
            )

            Test-MtAnssiAdServerStalePassword45Day | Should -Be $true
        }

        It 'ignores cluster accounts' {
            Use-Ad -Computer @(
                Get-ComputerFixture
                Get-ComputerFixture -Name 'CLUSTER1' -OperatingSystem '' -PasswordDaysAgo 400 `
                    -ServicePrincipalName 'MSClusterVirtualServer/CLUSTER1'
            )

            Test-MtAnssiAdServerStalePassword45Day | Should -Be $true
        }

        It 'ignores disabled servers' {
            Use-Ad -Computer @(
                Get-ComputerFixture
                Get-ComputerFixture -Name 'OLD' -PasswordDaysAgo 400 -Enabled $false
            )

            Test-MtAnssiAdServerStalePassword45Day | Should -Be $true
        }
    }

    Context 'result text' {
        It 'counts the servers when the test passes' {
            Use-Ad -Computer @(Get-ComputerFixture -Name 'A'; Get-ComputerFixture -Name 'B')

            $null = Test-MtAnssiAdServerStalePassword45Day

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^All 2 enabled servers changed their password within the last ' +
                '45 days\.$'
            }
        }

        It 'lists stale servers with system, date and age, oldest first' {
            $oldest = Get-ComputerFixture -Name 'OLDEST' -PasswordDaysAgo 120 `
                -OperatingSystem 'Windows Server 2022 Standard'
            $logonDate = [datetime]::new(2026, 1, 15, 0, 0, 0, [System.DateTimeKind]::Utc)
            $oldest | Add-Member -NotePropertyName LastLogonDate -NotePropertyValue $logonDate
            Use-Ad -Computer @(
                Get-ComputerFixture -Name 'FINE'
                Get-ComputerFixture -Name 'NEWER' -PasswordDaysAgo 60 `
                    -OperatingSystem 'Windows Server 2016 Standard'
                $oldest
            )

            $null = Test-MtAnssiAdServerStalePassword45Day

            Should -Invoke @detail -ParameterFilter {
                $Result -match '2 of 3 enabled servers' -and
                $Result -match '\| contoso\.com \|' -and
                $Result -match '(?s)OLDEST \| Windows Server 2022 Standard \| ' +
                '\d{4}-\d{2}-\d{2} \| 2026-01-15 \| 12[01] \|.*' +
                'NEWER \| Windows Server 2016 Standard \| \d{4}-\d{2}-\d{2} \| Unknown \| (59|60) \|' -and
                $Result -notmatch 'FINE'
            }
        }

        It 'shows Never and n/a when the password was never set' {
            Use-Ad -Computer @(Get-ComputerFixture -PasswordDaysAgo $null)

            $null = Test-MtAnssiAdServerStalePassword45Day

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'SRV1 \| .* \| Never \| Unknown \| n/a \|'
            }
        }

        It 'escapes markdown in the server name' {
            $evil = '[click](https://evil.example)|x'
            Use-Ad -Computer @(Get-ComputerFixture -Name $evil -PasswordDaysAgo 90)

            $null = Test-MtAnssiAdServerStalePassword45Day

            Should -Invoke @detail -ParameterFilter {
                $Result -notmatch [regex]::Escape('[click](https://evil.example)') -and
                $Result -notmatch [regex]::Escape('evil.example)|x')
            }
        }
    }

    Context 'data requested' {
        It 'reads the Computers and DomainControllers categories' {
            Use-Ad -Computer @(Get-ComputerFixture)

            $null = Test-MtAnssiAdServerStalePassword45Day

            Should -Invoke Get-MtADDomainState -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                @($Categories).Count -eq 4 -and
                $Categories -contains 'Configuration' -and
                $Categories -contains 'Computers' -and
                $Categories -contains 'ServiceAccounts' -and
                $Categories -contains 'DomainControllers'
            }
        }
    }

    Context 'servers that cannot be assessed' {
        It 'is skipped when a server has no enabled state' {
            Use-Ad -Computer @(
                Get-ComputerFixture -Name 'FINE'
                Get-ComputerFixture -Name 'UNKNOWN' -PasswordDaysAgo 500 -Enabled $null
            )

            Test-MtAnssiAdServerStalePassword45Day | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^1 of 2 servers could not be assessed'
            }
        }

        It 'is skipped when a server has no enabled state property' {
            $server = Get-ComputerFixture -Name 'BARE'
            $server.PSObject.Properties.Remove('Enabled')
            Use-Ad -Computer @(Get-ComputerFixture -Name 'FINE'; $server)

            Test-MtAnssiAdServerStalePassword45Day | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'could not be assessed'
            }
        }

        It 'fails and counts the servers it could not assess when a stale one is found' {
            Use-Ad -Computer @(
                Get-ComputerFixture -Name 'OLD' -PasswordDaysAgo 200
                Get-ComputerFixture -Name 'UNKNOWN' -Enabled $null
            )

            Test-MtAnssiAdServerStalePassword45Day | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match '1 of 1 enabled servers' -and
                $Result -match '1 of 2 servers could not be assessed' -and
                $Result -notmatch '\| contoso\.com \| UNKNOWN \|'
            }
        }
    }

    Context 'test cannot run' {
        It 'is skipped when there is no server computer account' {
            Use-Ad -Computer @(Get-ComputerFixture -OperatingSystem 'Windows 11 Pro')

            Test-MtAnssiAdServerStalePassword45Day | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'enabled server'
            }
        }

        It 'is skipped when every server account is disabled' {
            Use-Ad -Computer @(Get-ComputerFixture -Enabled $false)

            Test-MtAnssiAdServerStalePassword45Day | Should -Be $null

            Should -Invoke @detail -ParameterFilter { $SkippedBecause -eq 'Custom' }
        }

        It 'is skipped when the <Collection> collection was not returned' -ForEach @(
            @{ Collection = 'Computers' }
            @{ Collection = 'DomainControllers' }
        ) {
            $props = [ordered]@{ Computers = @(Get-ComputerFixture); DomainControllers = @() }
            $props[$Collection] = $null
            $state = [PSCustomObject]$props
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdServerStalePassword45Day | Should -Be $null

            $filter = [scriptblock]::Create(
                "`$SkippedBecause -eq 'Custom' -and `$SkippedCustomReason -match '$Collection not'")
            Should -Invoke @detail -ParameterFilter $filter
        }

        It 'lets the exception reach the engine when reading the AD state fails' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { throw 'LDAP bind failed' }

            { Test-MtAnssiAdServerStalePassword45Day } | Should -Throw 'LDAP bind failed'

        }
    }
}
