BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    # A native test is not part of the module: define its function in the module scope so that
    # the mocks of the internal helpers apply, and call it through a proxy of the same name.
    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.044.ps1"
    InModuleScope Maester -Parameters @{ Path = $script:testFile; Name = 'Test-MtAnssiAdUserKerberosPreauthDisabled' } {
        param($Path, $Name)
        $text = (Get-Content -LiteralPath $Path -Raw) -replace "function $Name", "function script:$Name"
        Invoke-Expression $text
    }

    function Test-MtAnssiAdUserKerberosPreauthDisabled {
        InModuleScope Maester { Test-MtAnssiAdUserKerberosPreauthDisabled }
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
            [AllowNull()] [object] $NoPreAuth = $false,
            [AllowNull()] [Nullable[int]] $PasswordDaysAgo = 30
        )
        $passwordLastSet = $null
        if ($null -ne $PasswordDaysAgo) {
            $passwordLastSet = (Get-Date).ToUniversalTime().AddDays(-$PasswordDaysAgo)
        }
        [PSCustomObject]@{
            SamAccountName        = $Name
            Enabled               = $Enabled
            DoesNotRequirePreAuth = $NoPreAuth
            PasswordLastSet       = $passwordLastSet
            LastLogonDate         = $null
        }
    }
}

Describe 'Test-MtAnssiAdUserKerberosPreauthDisabled' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
    }

    Context 'verdict for a single account' {
        It '<Name>' -ForEach @(
            @{ Name = 'fails for an enabled account without preauthentication'
                Enabled = $true; NoPreAuth = $true; Expected = $false }
            @{ Name = 'passes for an enabled account that requires preauthentication'
                Enabled = $true; NoPreAuth = $false; Expected = $true }
            @{ Name = 'fails for a disabled account without preauthentication'
                Enabled = $false; NoPreAuth = $true; Expected = $false }
            @{ Name = 'passes for a disabled account that requires preauthentication'
                Enabled = $false; NoPreAuth = $false; Expected = $true }
        ) {
            $user = Get-UserFixture -Enabled $Enabled -NoPreAuth $NoPreAuth
            $state = [PSCustomObject]@{ Users = @($user, (Get-UserFixture -Name 'other')) }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserKerberosPreauthDisabled | Should -Be $Expected
        }

        It 'reads only the Users category of the AD state' {
            $state = [PSCustomObject]@{ Users = @() }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdUserKerberosPreauthDisabled

            Should -Invoke Get-MtADDomainState -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter { @($Categories).Count -eq 1 -and $Categories -contains 'Users' }
        }
    }

    Context 'several accounts' {
        BeforeEach {
            $state = [PSCustomObject]@{
                Users = @(
                    Get-UserFixture -Name 'roastable' -NoPreAuth $true -PasswordDaysAgo 400
                    Get-UserFixture -Name 'neverset' -NoPreAuth $true -PasswordDaysAgo $null
                    Get-UserFixture -Name 'fine'
                    Get-UserFixture -Name 'disabledflagged' -Enabled $false -NoPreAuth $true
                )
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
        }

        It 'fails when at least one account has preauthentication disabled' {
            Test-MtAnssiAdUserKerberosPreauthDisabled | Should -Be $false
        }

        It 'lists the enabled and disabled accounts without preauthentication with their state' {
            $null = Test-MtAnssiAdUserKerberosPreauthDisabled

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'Found 3 user account\(s\) that do not require Kerberos' -and
                $Result -match '1 of them disabled' -and
                $Result -match '\| Account \| Enabled \|' -and
                $Result -match 'roastable \| True \| \d{4}-\d{2}-\d{2} \|' -and
                $Result -match 'neverset \| True \| Never \|' -and
                $Result -match 'disabledflagged \| False \|' -and
                $Result -notmatch 'fine'
            }
        }
    }

    Context 'no account without preauthentication' {
        It 'passes and says so' {
            $state = [PSCustomObject]@{ Users = @(Get-UserFixture -Name 'fine') }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserKerberosPreauthDisabled | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -eq 'No user account has Kerberos preauthentication disabled.'
            }
        }

    }

    Context 'accounts that cannot be assessed' {
        It 'is skipped when <Kind> account has no DoesNotRequirePreAuth' -ForEach @(
            @{ Kind = 'an enabled'; Enabled = $true }
            @{ Kind = 'a disabled'; Enabled = $false }
        ) {
            $user = Get-UserFixture -Name 'unread' -Enabled $Enabled -NoPreAuth $null
            $state = [PSCustomObject]@{ Users = @($user, (Get-UserFixture -Name 'fine')) }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserKerberosPreauthDisabled | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^1 of \d+ user accounts could not be assessed'
            }
        }

        It 'is skipped when an account has no DoesNotRequirePreAuth property' {
            $user = Get-UserFixture -Name 'bare'
            $user.PSObject.Properties.Remove('DoesNotRequirePreAuth')
            $state = [PSCustomObject]@{ Users = @($user, (Get-UserFixture -Name 'fine')) }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserKerberosPreauthDisabled | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^1 of 2 user accounts could not be assessed'
            }
        }

        It 'is skipped when the user list holds a null entry' {
            $state = [PSCustomObject]@{ Users = @($null, (Get-UserFixture -Name 'fine')) }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserKerberosPreauthDisabled | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^1 of \d+ user accounts could not be assessed'
            }
        }

        It 'does not need the enabled state to pass' {
            $state = [PSCustomObject]@{
                Users = @(
                    Get-UserFixture -Name 'unknown' -Enabled $null
                    Get-UserFixture -Name 'fine'
                )
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserKerberosPreauthDisabled | Should -Be $true
        }

        It 'reports an account without preauthentication whose enabled state was not returned' {
            $state = [PSCustomObject]@{
                Users = @(Get-UserFixture -Name 'unknown' -Enabled $null -NoPreAuth $true)
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserKerberosPreauthDisabled | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'Found 1 user account' -and
                $Result -match 'unknown \|  \|' -and
                $Result -notmatch 'could not be assessed'
            }
        }

        It 'fails and counts the accounts it could not assess when one is found' {
            $state = [PSCustomObject]@{
                Users = @(
                    Get-UserFixture -Name 'flagged' -NoPreAuth $true
                    Get-UserFixture -Name 'unread' -NoPreAuth $null
                    Get-UserFixture -Name 'unknown' -Enabled $null
                )
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserKerberosPreauthDisabled | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'Found 1 user account' -and
                $Result -match '1 of 3 user accounts could not be assessed' -and
                $Result -match 'flagged' -and
                $Result -notmatch 'unread' -and
                $Result -notmatch 'unknown'
            }
        }
    }

    Context 'test cannot run' {
        It 'is skipped when the user list is empty' {
            $state = [PSCustomObject]@{ Users = @() }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserKerberosPreauthDisabled | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'No user account was collected'
            }
        }

        It 'passes when every account is disabled and requires preauthentication' {
            $users = @($false, $false | ForEach-Object { Get-UserFixture -Enabled $_ })
            $state = [PSCustomObject]@{ Users = $users }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserKerberosPreauthDisabled | Should -Be $true
        }

        It 'lets the exception reach the engine when reading the AD state fails' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { throw 'LDAP bind failed' }

            { Test-MtAnssiAdUserKerberosPreauthDisabled } | Should -Throw 'LDAP bind failed'

        }
    }

    Context 'account names come from the directory' {
        It 'escapes markdown in the account name' {
            $evil = '[click](https://evil.example)|x'
            $state = [PSCustomObject]@{ Users = @(Get-UserFixture -Name $evil -NoPreAuth $true) }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdUserKerberosPreauthDisabled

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

        Test-MtAnssiAdUserKerberosPreauthDisabled | Should -Be $null

        $filter = [scriptblock]::Create(
            "`$SkippedBecause -eq 'Custom' -and `$SkippedCustomReason -match '$Collection'")
        Should -Invoke @detail -ParameterFilter $filter
    }
}
