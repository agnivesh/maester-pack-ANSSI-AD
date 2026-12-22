BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    # A native test is not part of the module: define its function in the module scope so that
    # the mocks of the internal helpers apply, and call it through a proxy of the same name.
    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.037.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdAccountDormant {
        InModuleScope Maester { Test-MtAnssiAdAccountDormant }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }

    function Get-DaysAgo {
        param([AllowNull()] [Nullable[int]] $Days)
        if ($null -eq $Days) { return $null }
        (Get-Date).ToUniversalTime().AddDays(-$Days)
    }

    function Get-AccountFixture {
        param(
            [string] $Name = 'account',
            [AllowNull()] [object] $Enabled = $true,
            [AllowNull()] [Nullable[int]] $PasswordDaysAgo = 30,
            [AllowNull()] [Nullable[int]] $LogonDaysAgo = 1,
            [AllowNull()] [Nullable[int]] $CreatedDaysAgo = 3000
        )
        [PSCustomObject]@{
            SamAccountName  = $Name
            Enabled         = $Enabled
            PasswordLastSet = Get-DaysAgo $PasswordDaysAgo
            LastLogonDate   = Get-DaysAgo $LogonDaysAgo
            Created         = Get-DaysAgo $CreatedDaysAgo
        }
    }

    # A domain always has the computer account of a domain controller.
    function Get-ControllerFixture {
        Get-AccountFixture -Name 'DC1$'
    }

    # Passwords older than three years, no logon for over a year: dormant.
    function Get-DormantFixture {
        param([string] $Name = 'dormant')
        Get-AccountFixture -Name $Name -PasswordDaysAgo 1200 -LogonDaysAgo 400
    }

    function Get-AccountList {
        param([string] $Prefix, [int] $Dormant = 0, [int] $Active = 0)
        for ($i = 1; $i -le $Dormant; $i++) { Get-DormantFixture -Name "$Prefix-dormant$i" }
        for ($i = 1; $i -le $Active; $i++) { Get-AccountFixture -Name "$Prefix-active$i" }
    }
}

Describe 'Test-MtAnssiAdAccountDormant' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
    }

    # A single enabled account is 100% of the accounts: dormant fails, otherwise passes.
    Context 'what makes an account dormant' {
        It '<Name>' -ForEach @(
            @{ Name = 'fails for an old password and no logon for over a year'
                Password = 1200; Logon = 400; Created = 3000; Expected = $false }
            @{ Name = 'passes when the account logged on within the year'
                Password = 1200; Logon = 360; Created = 3000; Expected = $true }
            @{ Name = 'fails when the last logon is just over a year ago'
                Password = 1200; Logon = 370; Created = 3000; Expected = $false }
            @{ Name = 'passes when the password changed within three years'
                Password = 1000; Logon = 400; Created = 3000; Expected = $true }
            @{ Name = 'fails when the account never logged on and was created over a year ago'
                Password = 1200; Logon = $null; Created = 400; Expected = $false }
            @{ Name = 'passes when the account never logged on but is recent'
                Password = 1200; Logon = $null; Created = 100; Expected = $true }
            @{ Name = 'fails when the password was never set'
                Password = $null; Logon = 400; Created = 3000; Expected = $false }
            @{ Name = 'passes when the password changed recently'
                Password = 30; Logon = 400; Created = 3000; Expected = $true }
        ) {
            $account = Get-AccountFixture -PasswordDaysAgo $Password -LogonDaysAgo $Logon `
                -CreatedDaysAgo $Created
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Users = @($account); Computers = @(Get-ControllerFixture)
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdAccountDormant | Should -Be $Expected
        }

        It 'ignores disabled dormant accounts, in the count and in the total' {
            $disabled = Get-AccountFixture -Enabled $false -PasswordDaysAgo 1200 -LogonDaysAgo 400
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Users = @($disabled, (Get-AccountFixture -Name 'active'))
                Computers = @(Get-ControllerFixture)
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdAccountDormant | Should -Be $true

            Should -Invoke @detail -ParameterFilter { $Result -match '^0 of 2 enabled accounts' }
        }

        It 'ignores disabled dormant computers, in the count and in the total' {
            $disabled = Get-AccountFixture -Name 'pc$' -Enabled $false -PasswordDaysAgo 1200 `
                -LogonDaysAgo 400
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Users = @(Get-AccountFixture -Name 'active')
                Computers = @($disabled, (Get-ControllerFixture))
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdAccountDormant | Should -Be $true

            Should -Invoke @detail -ParameterFilter { $Result -match '^0 of 2 enabled accounts' }
        }

        It 'reads the Users and Computers categories of the AD state' {
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Users = @(); Computers = @()
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdAccountDormant

            Should -Invoke Get-MtADDomainState -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                @($Categories).Count -eq 3 -and
                $Categories -contains 'Configuration' -and
                $Categories -contains 'Users' -and
                $Categories -contains 'Computers'
            }
        }
    }

    Context 'threshold of 25% of the enabled accounts, users and computers together' {
        It '<Name>' -ForEach @(
            @{ Name = 'passes at exactly 25%'
                UserDormant = 13; ComputerDormant = 12; Expected = $true }
            @{ Name = 'fails just above 25%'
                UserDormant = 13; ComputerDormant = 13; Expected = $false }
            @{ Name = 'passes with no dormant account'
                UserDormant = 0; ComputerDormant = 0; Expected = $true }
            @{ Name = 'counts only dormant users against the whole population'
                UserDormant = 26; ComputerDormant = 0; Expected = $false }
            @{ Name = 'counts only dormant computers against the whole population'
                UserDormant = 0; ComputerDormant = 25; Expected = $true }
        ) {
            $users = @(Get-AccountList -Prefix 'user' -Dormant $UserDormant `
                    -Active (50 - $UserDormant))
            $computers = @(Get-AccountList -Prefix 'pc' -Dormant $ComputerDormant `
                    -Active (50 - $ComputerDormant))
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Users = $users; Computers = $computers
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdAccountDormant | Should -Be $Expected
        }
    }

    Context 'result text' {
        It 'gives the count and the rounded percentage when the test passes' {
            $users = @(Get-AccountList -Prefix 'user' -Dormant 1 -Active 11)
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Users = $users; Computers = @(Get-ControllerFixture)
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdAccountDormant

            Should -Invoke @detail -ParameterFilter {
                $Result -match '1 of 13 enabled accounts \(7\.7%\) are dormant' -and
                $Result -match 'The limit is 25%' -and $Result -notmatch '\| Type \|'
            }
        }

        It 'lists the dormant accounts with their type, oldest password first' {
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Users     = @(
                    Get-AccountFixture -Name 'NEWER' -PasswordDaysAgo 1200 -LogonDaysAgo 400
                    Get-AccountFixture -Name 'OLDEST' -PasswordDaysAgo 5000 -LogonDaysAgo 900
                )
                Computers = @(
                    Get-AccountFixture -Name 'MIDDLE$' -PasswordDaysAgo 2000 -LogonDaysAgo 500
                    Get-AccountFixture -Name 'active$'
                )
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdAccountDormant

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'User \| OLDEST \| \d{4}-\d{2}-\d{2} \|' -and
                $Result -match 'Computer \| MIDDLE\$ \|' -and
                $Result.IndexOf('OLDEST') -lt $Result.IndexOf('MIDDLE') -and
                $Result.IndexOf('MIDDLE') -lt $Result.IndexOf('NEWER') -and
                $Result -notmatch 'active' -and $Result -match 'more than the 25% limit'
            }
        }

        It 'shows Never for an account that never logged on' {
            $account = Get-AccountFixture -Name 'ghost' -PasswordDaysAgo 1200 -LogonDaysAgo $null `
                -CreatedDaysAgo 400
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Users = @($account); Computers = @(Get-ControllerFixture)
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdAccountDormant

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'ghost \| \d{4}-\d{2}-\d{2} \| Never \| \d{4}-\d{2}-\d{2} \|'
            }
        }

        It 'caps the table at 100 accounts' {
            $users = @(Get-AccountList -Prefix 'user' -Dormant 150 -Active 50)
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Users = $users; Computers = @(Get-ControllerFixture)
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdAccountDormant | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'Showing the first 100 of 150' -and
                [regex]::Matches($Result, '\| User \| user-dormant\d+ \|').Count -eq 100
            }
        }

        It 'starts each row with the domain read from the distinguished name of the account' {
            $account = Get-DormantFixture -Name 'faraway'
            $account | Add-Member -NotePropertyName DistinguishedName `
                -NotePropertyValue 'CN=faraway,CN=Users,DC=child,DC=contoso,DC=com'
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Users = @($account); Computers = @(Get-ControllerFixture)
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdAccountDormant

            Should -Invoke @detail -ParameterFilter {
                $Result -match '\| child\.contoso\.com \| User \| faraway \|'
            }
        }
    }

    Context 'no account to evaluate' {
        It 'is skipped when <Name>' -ForEach @(
            @{ Name = 'the user list is empty'
                Users = @(); Computers = @(@{ Name = 'DC1$'; Enabled = $true }) }
            @{ Name = 'the computer list is empty'
                Users = @(@{ Name = 'user'; Enabled = $true }); Computers = @() }
            @{ Name = 'no account is enabled'
                Users = @(@{ Name = 'user'; Enabled = $false })
                Computers = @(@{ Name = 'DC1$'; Enabled = $false }) }
        ) {
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Users     = @($Users | ForEach-Object { Get-AccountFixture @_ })
                Computers = @($Computers | ForEach-Object { Get-AccountFixture @_ })
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdAccountDormant | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'No enabled user or computer account was collected'
            }
        }
    }

    Context 'accounts that cannot be assessed' {
        # With the domain controller, 1 dormant and 1 active user are 33%; with the unknown
        # account enabled and active as well, 25%.
        It 'is skipped when <Name>' -ForEach @(
            @{ Name = 'an account has no enabled state and the limit is not exceeded'
                Dormant = 0; Active = 10; Unknown = 'unknown' }
            @{ Name = 'the user list holds a null entry'
                Dormant = 0; Active = 10; Unknown = $null }
            @{ Name = 'the accounts it could not assess may keep the share at the limit'
                Dormant = 1; Active = 1; Unknown = 'unknown' }
        ) {
            $extra = $null
            if ($Unknown) { $extra = Get-AccountFixture -Name $Unknown -Enabled $null }
            $users = @(Get-AccountList -Prefix 'user' -Dormant $Dormant -Active $Active) + @($extra)
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Users = $users; Computers = @(Get-ControllerFixture)
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdAccountDormant | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^1 of \d+ accounts could not be assessed'
            }
        }

        It 'fails and counts them when the limit is exceeded anyway' {
            # 2 of 4 is above 25% even with the unknown account enabled and active.
            $users = @(Get-AccountList -Prefix 'user' -Dormant 2) +
                @(Get-AccountFixture -Name 'unknown' -Enabled $null -PasswordDaysAgo 1200)
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Users = $users; Computers = @(Get-ControllerFixture)
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdAccountDormant | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^2 of 3 enabled accounts' -and
                $Result -match '1 of 4 accounts could not be assessed' -and
                $Result -notmatch 'unknown'
            }
        }

        It 'counts enabled account without dates in EnabledCount and fails above 25%' {
            $noDates = Get-AccountFixture -Name 'nodates' -Enabled $true `
                -LogonDaysAgo $null -CreatedDaysAgo $null
            $computers = @(Get-AccountList -Prefix 'pc' -Dormant 2 -Active 1)
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Users = @($noDates); Computers = $computers
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdAccountDormant | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^2 of 4 enabled accounts' -and
                $Result -match 'userAccountControl or activity dates'
            }
        }

        It 'mentions activity dates when skipping for an enabled account without dates' {
            $noDates = Get-AccountFixture -Name 'nodates' -Enabled $true `
                -LogonDaysAgo $null -CreatedDaysAgo $null
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Users     = @($noDates, (Get-AccountFixture -Name 'active'))
                Computers = @(Get-ControllerFixture)
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdAccountDormant | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'userAccountControl or activity dates'
            }
        }

        It 'does not double-count enabled accounts without dates in the upper bound' {
            $noDates = Get-AccountFixture -Name 'nodates' -Enabled $true `
                -LogonDaysAgo $null -CreatedDaysAgo $null
            $users = @(Get-AccountList -Prefix 'user' -Dormant 2 -Active 3) + @($noDates)
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Users = $users; Computers = @(Get-ControllerFixture)
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdAccountDormant | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^2 of 7 enabled accounts \(28\.6%\)' -and
                $Result -match '1 of 7 accounts could not be assessed'
            }
        }

        It 'still skips when an account with unknown Enabled keeps the share at 25%' {
            $unknown = Get-AccountFixture -Name 'unknown' -Enabled $null
            $users = @(Get-AccountList -Prefix 'user' -Dormant 2 -Active 4) + @($unknown)
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Users = $users; Computers = @(Get-ControllerFixture)
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdAccountDormant | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^1 of 8 accounts could not be assessed'
            }
        }
    }

    Context 'test cannot run' {
        It 'lets the exception reach the engine when reading the AD state fails' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { throw 'LDAP bind failed' }

            { Test-MtAnssiAdAccountDormant } | Should -Throw 'LDAP bind failed'

        }
    }

    Context 'account names come from the directory' {
        It 'escapes markdown in the account name' {
            $evil = '[click](https://evil.example)|x'
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Users     = @(Get-DormantFixture -Name $evil)
                Computers = @(Get-ControllerFixture)
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdAccountDormant

            Should -Invoke @detail -ParameterFilter {
                $Result -notmatch [regex]::Escape('[click](https://evil.example)') -and
                $Result -notmatch [regex]::Escape('evil.example)|x')
            }
        }
    }

    It 'is skipped when the <Collection> collection was not returned' -ForEach @(
        @{ Collection = 'Users' }
        @{ Collection = 'Computers' }
    ) {
        $props = [ordered]@{ Users = @(); Computers = @() }
        $props[$Collection] = $null
        $state = [PSCustomObject]$props
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

        Test-MtAnssiAdAccountDormant | Should -Be $null

        $filter = [scriptblock]::Create(
            "`$SkippedBecause -eq 'Custom' -and `$SkippedCustomReason -match '$Collection'")
        Should -Invoke @detail -ParameterFilter $filter
    }
}
