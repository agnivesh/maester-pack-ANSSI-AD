BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    # A native test is not part of the module: define its function in the module scope so that
    # the mocks of the internal helpers apply, and call it through a proxy of the same name.
    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.041.ps1"
    InModuleScope Maester -Parameters @{ Path = $script:testFile; Name = 'Test-MtAnssiAdUserNeverExpiringPassword' } {
        param($Path, $Name)
        $text = (Get-Content -LiteralPath $Path -Raw) -replace "function $Name", "function script:$Name"
        Invoke-Expression $text
    }

    function Test-MtAnssiAdUserNeverExpiringPassword {
        InModuleScope Maester { Test-MtAnssiAdUserNeverExpiringPassword }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }

    function Get-UserFixture {
        param(
            [string] $Name = 'user',
            [AllowNull()] [object] $Enabled = $true,
            [AllowNull()] [object] $NeverExpires = $false,
            [int] $PasswordDaysAgo = 30
        )
        [PSCustomObject]@{
            SamAccountName       = $Name
            Enabled              = $Enabled
            PasswordNeverExpires = $NeverExpires
            PasswordLastSet      = (Get-Date).ToUniversalTime().AddDays(-$PasswordDaysAgo)
            LastLogonDate        = $null
        }
    }

    # A population with the given number of normal and never-expiring accounts.
    function Get-Population {
        param(
            [int] $Normal = 0,
            [int] $NeverExpiring = 0,
            [bool] $Enabled = $true
        )
        for ($i = 1; $i -le $Normal; $i++) {
            Get-UserFixture -Name "normal$i" -Enabled $Enabled
        }
        for ($i = 1; $i -le $NeverExpiring; $i++) {
            Get-UserFixture -Name "never$i" -Enabled $Enabled -NeverExpires $true
        }
    }
}

Describe 'Test-MtAnssiAdUserNeverExpiringPassword' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
    }

    Context 'threshold of 10% of the enabled accounts' {
        It '<Name>' -ForEach @(
            @{ Name = 'passes with no never-expiring password'
                Normal = 100; Never = 0; Expected = $true }
            @{ Name = 'passes at exactly 10%'
                Normal = 90; Never = 10; Expected = $true }
            @{ Name = 'fails just above 10%'
                Normal = 89; Never = 11; Expected = $false }
            @{ Name = 'fails when every account never expires'
                Normal = 0; Never = 1; Expected = $false }
            @{ Name = 'passes at exactly 10% on a small population'
                Normal = 9; Never = 1; Expected = $true }
            @{ Name = 'fails at 20% on a small population'
                Normal = 4; Never = 1; Expected = $false }
        ) {
            $users = @(Get-Population -Normal $Normal -NeverExpiring $Never)
            $state = [PSCustomObject]@{ Users = $users }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserNeverExpiringPassword | Should -Be $Expected
        }

        It 'ignores disabled accounts in the count' {
            $users = @(Get-Population -Normal 100 -NeverExpiring 5) +
                @(Get-Population -Normal 0 -NeverExpiring 50 -Enabled $false)
            $state = [PSCustomObject]@{ Users = $users }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserNeverExpiringPassword | Should -Be $true
        }

        It 'ignores disabled accounts in the total' {
            $users = @(Get-Population -Normal 71 -NeverExpiring 9) +
                @(Get-Population -Normal 100 -NeverExpiring 0 -Enabled $false)
            $state = [PSCustomObject]@{ Users = $users }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserNeverExpiringPassword | Should -Be $false
        }

        It 'reads only the Users category of the AD state' {
            $state = [PSCustomObject]@{ Users = @() }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdUserNeverExpiringPassword

            Should -Invoke Get-MtADDomainState -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter { @($Categories).Count -eq 1 -and $Categories -contains 'Users' }
        }
    }

    Context 'result text' {
        It 'gives the count and the rounded percentage when the test passes' {
            $state = [PSCustomObject]@{ Users = @(Get-Population -Normal 11 -NeverExpiring 1) }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdUserNeverExpiringPassword

            Should -Invoke @detail -ParameterFilter {
                $Result -match '1 of 12 enabled user accounts \(8\.3%\)' -and
                $Result -notmatch '\| Account \|'
            }
        }

        It 'lists the accounts with the oldest password first when the test fails' {
            $state = [PSCustomObject]@{
                Users = @(
                    Get-UserFixture -Name 'NEWER' -NeverExpires $true -PasswordDaysAgo 10
                    Get-UserFixture -Name 'OLDEST' -NeverExpires $true -PasswordDaysAgo 4000
                    Get-UserFixture -Name 'MIDDLE' -NeverExpires $true -PasswordDaysAgo 400
                )
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdUserNeverExpiringPassword

            Should -Invoke @detail -ParameterFilter {
                $Result.IndexOf('OLDEST') -ge 0 -and
                $Result.IndexOf('OLDEST') -lt $Result.IndexOf('MIDDLE') -and
                $Result.IndexOf('MIDDLE') -lt $Result.IndexOf('NEWER') -and
                $Result -match 'more than the 10% limit'
            }
        }

        It 'caps the table at the 100 accounts with the oldest password' {
            $never = @(1..150 | ForEach-Object {
                    Get-UserFixture -Name "never$_" -NeverExpires $true -PasswordDaysAgo (1000 - $_)
                })
            $state = [PSCustomObject]@{ Users = @(Get-Population -Normal 50) + $never }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserNeverExpiringPassword | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'Showing the first 100 of 150' -and
                [regex]::Matches($Result, '\| never\d+ \|').Count -eq 100 -and
                $Result -match '\| never100 \|' -and
                $Result -notmatch '\| never101 \|'
            }
        }

        It 'does not list accounts whose password can expire' {
            $state = [PSCustomObject]@{ Users = @(Get-Population -Normal 5 -NeverExpiring 5) }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdUserNeverExpiringPassword

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'never1 ' -and $Result -notmatch 'normal'
            }
        }
    }

    Context 'no enabled user account' {
        It 'is skipped when <Name>' -ForEach @(
            @{ Name = 'only disabled accounts were collected'; Disabled = 3 }
            @{ Name = 'the user list is empty'; Disabled = 0 }
        ) {
            $state = [PSCustomObject]@{
                Users = @(Get-Population -Normal 0 -NeverExpiring $Disabled -Enabled $false)
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserNeverExpiringPassword | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'No enabled user account was collected'
            }
        }
    }

    Context 'accounts that cannot be assessed' {
        It 'is skipped when an account has no <Property> and the limit is not exceeded' -ForEach @(
            @{ Property = 'Enabled' }
            @{ Property = 'PasswordNeverExpires' }
        ) {
            $user = Get-UserFixture -Name 'unread'
            $user.$Property = $null
            $state = [PSCustomObject]@{
                Users = @(Get-Population -Normal 95 -NeverExpiring 5) + @($user)
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserNeverExpiringPassword | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^1 of \d+ user accounts could not be assessed'
            }
        }

        It 'is skipped when an account has no PasswordNeverExpires property' {
            $user = Get-UserFixture -Name 'bare'
            $user.PSObject.Properties.Remove('PasswordNeverExpires')
            $state = [PSCustomObject]@{ Users = @($user, (Get-UserFixture -Name 'fine')) }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserNeverExpiringPassword | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^1 of 2 user accounts could not be assessed'
            }
        }

        It 'is skipped when the user list holds a null entry' {
            $state = [PSCustomObject]@{ Users = @(Get-Population -Normal 10) + @($null) }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserNeverExpiringPassword | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^1 of \d+ user accounts could not be assessed'
            }
        }

        It 'is skipped when the accounts it could not assess may keep the share under the limit' {
            # 2 of 19 is above 10%; 2 of 20, with the unread account enabled and expiring, is not.
            $state = [PSCustomObject]@{
                Users = @(Get-Population -Normal 17 -NeverExpiring 2) +
                    @(Get-UserFixture -Name 'unread' -NeverExpires $null)
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserNeverExpiringPassword | Should -Be $null

            Should -Invoke @detail -ParameterFilter { $SkippedBecause -eq 'Custom' }
        }

        It 'fails and counts them when the limit is exceeded anyway (<Property>)' -ForEach @(
            @{ Property = 'Enabled' }
            @{ Property = 'PasswordNeverExpires' }
        ) {
            # 2 of 11 is above 10% even with the unread account enabled and expiring.
            $user = Get-UserFixture -Name 'unread'
            $user.$Property = $null
            $state = [PSCustomObject]@{
                Users = @(Get-Population -Normal 8 -NeverExpiring 2) + @($user)
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserNeverExpiringPassword | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match '2 of 10 enabled user accounts' -and
                $Result -match '1 of 11 user accounts could not be assessed' -and
                $Result -notmatch 'unread'
            }
        }

        It 'ignores a disabled account whose flag was not returned' {
            $state = [PSCustomObject]@{
                Users = @(Get-Population -Normal 10) +
                    @(Get-UserFixture -Name 'off' -Enabled $false -NeverExpires $null)
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserNeverExpiringPassword | Should -Be $true
        }
    }

    Context 'test cannot run' {
        It 'lets the exception reach the engine when reading the AD state fails' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { throw 'LDAP bind failed' }

            { Test-MtAnssiAdUserNeverExpiringPassword } | Should -Throw 'LDAP bind failed'

        }
    }

    Context 'account names come from the directory' {
        It 'escapes markdown in the account name' {
            $evil = '[click](https://evil.example)|x'
            $state = [PSCustomObject]@{
                Users = @(Get-UserFixture -Name $evil -NeverExpires $true)
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdUserNeverExpiringPassword

            Should -Invoke @detail -ParameterFilter {
                $Result -notmatch [regex]::Escape('[click](https://evil.example)') -and
                $Result -notmatch [regex]::Escape('evil.example)|x')
            }
        }
    }

    It 'is skipped when the <Collection> collection was not returned' -ForEach @(
        @{ Collection = 'Users' }
    ) {
        $props = [ordered]@{ Users = @() }
        $props[$Collection] = $null
        $state = [PSCustomObject]$props
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

        Test-MtAnssiAdUserNeverExpiringPassword | Should -Be $null

        $filter = [scriptblock]::Create(
            "`$SkippedBecause -eq 'Custom' -and `$SkippedCustomReason -match '$Collection'")
        Should -Invoke @detail -ParameterFilter $filter
    }
}
