BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    # A native test is not part of the module: define its function in the module scope so that
    # the mocks of the internal helpers apply, and call it through a proxy of the same name.
    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.083.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdReversiblePassword {
        InModuleScope Maester { Test-MtAnssiAdReversiblePassword }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }

    # Decimal values: a hexadecimal literal bound to [object] keeps its text.
    # 512 is NORMAL_ACCOUNT, 640 adds ENCRYPTED_TEXT_PWD_ALLOWED (0x80).
    function Get-UserFixture {
        param(
            [string] $Name = 'user',
            [AllowNull()] [object] $Enabled = $true,
            [AllowNull()] [object] $Uac = 512
        )
        [PSCustomObject]@{
            SamAccountName     = $Name
            Enabled            = $Enabled
            UserAccountControl = $Uac
            PasswordLastSet    = (Get-Date).ToUniversalTime().AddDays(-30)
            LastLogonDate      = $null
        }
    }

    # 4096 is WORKSTATION_TRUST_ACCOUNT, 4224 adds ENCRYPTED_TEXT_PWD_ALLOWED.
    function Get-ComputerFixture {
        param(
            [string] $Name = 'PC1$',
            [AllowNull()] [object] $Enabled = $true,
            [AllowNull()] [object] $Uac = 4096
        )
        Get-UserFixture -Name $Name -Enabled $Enabled -Uac $Uac
    }

    function New-State {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param(
            [AllowNull()] [object[]] $User,
            [AllowNull()] [object[]] $Computer = @(Get-ComputerFixture -Name 'FINEPC$'),
            [AllowNull()] [object] $Configuration = @{ DsHeuristics = '' }
        )
        [PSCustomObject]@{
            Users = $User; Computers = $Computer; Configuration = $Configuration }
    }
}

Describe 'Test-MtAnssiAdReversiblePassword' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
    }

    Context 'List Object mode' {
        It 'is skipped when <Name>, as an account may be hidden' -ForEach @(
            @{ Name = 'the mode is on'; Configuration = @{ DsHeuristics = '001' } }
            @{ Name = 'Maester returned no configuration'; Configuration = $null }
        ) {
            $state = New-State -User @((Get-UserFixture)) -Configuration $Configuration
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdReversiblePassword | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'List Object mode'
            }
        }

        It 'still fails for an account it finds, and says that more may exist' {
            $state = New-State -User @((Get-UserFixture -Uac 640)) `
                -Configuration @{ DsHeuristics = '001' }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdReversiblePassword | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'hidden from search results'
            }
        }
    }

    Context 'verdict for a single account' {
        It '<Name>' -ForEach @(
            @{ Name = 'fails for an enabled account with reversible encryption'
                Enabled = $true; Uac = 640; Expected = $false }
            @{ Name = 'passes for an enabled account without it'
                Enabled = $true; Uac = 512; Expected = $true }
            @{ Name = 'fails for a disabled account with reversible encryption'
                Enabled = $false; Uac = 642; Expected = $false }
            @{ Name = 'passes for a disabled account without it'
                Enabled = $false; Uac = 514; Expected = $true }
        ) {
            $user = Get-UserFixture -Enabled $Enabled -Uac $Uac
            $state = New-State -User @($user, (Get-UserFixture -Name 'other'))
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdReversiblePassword | Should -Be $Expected
        }

        It 'reads only the users, the computers and the configuration' {
            $state = New-State -User @(Get-UserFixture)
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdReversiblePassword

            Should -Invoke Get-MtADDomainState -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                @($Categories).Count -eq 3 -and $Categories -contains 'Users' -and
                $Categories -contains 'Computers' -and $Categories -contains 'Configuration'
            }
        }
    }

    Context 'several accounts' {
        BeforeEach {
            $state = New-State -User @(
                Get-UserFixture -Name 'reversible' -Uac 640
                Get-UserFixture -Name 'fine'
                Get-UserFixture -Name 'disabledreversible' -Enabled $false -Uac 642
            ) -Computer @(Get-ComputerFixture -Name 'OLDPC$' -Uac 4224)
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
        }

        It 'fails when at least one account has the flag' {
            Test-MtAnssiAdReversiblePassword | Should -Be $false
        }

        It 'lists the enabled and disabled accounts with their type and state' {
            $null = Test-MtAnssiAdReversiblePassword

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'Found 3 account\(s\) that store their password with reversible' -and
                $Result -match '1 of them disabled' -and
                $Result -match '\| Type \| Account \| Enabled \|' -and
                $Result -match 'User \| reversible \| True \|' -and
                $Result -match 'User \| disabledreversible \| False \|' -and
                $Result -match 'Computer \| OLDPC\$ \| True \|' -and
                $Result -notmatch 'fine'
            }
        }
    }

    Context 'no account with reversible encryption' {
        It 'passes and says so' {
            $state = New-State -User @(Get-UserFixture -Name 'fine')
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdReversiblePassword | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -like ('No user or computer account stores its password with ' +
                    'reversible encryption.*')
            }
        }
    }

    Context 'accounts that cannot be assessed' {
        It 'is skipped when <Kind> account has no userAccountControl (<Uac>)' -ForEach @(
            @{ Kind = 'an enabled user'; Enabled = $true; Uac = $null }
            @{ Kind = 'a disabled user'; Enabled = $false; Uac = $null }
            @{ Kind = 'a user'; Enabled = $true; Uac = 0 }
        ) {
            $user = Get-UserFixture -Name 'unread' -Enabled $Enabled -Uac $Uac
            $state = New-State -User @($user, (Get-UserFixture -Name 'fine'))
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdReversiblePassword | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^1 of 3 user and computer accounts could not'
            }
        }

        It 'is skipped when a computer userAccountControl was not read' {
            $state = New-State -User @(Get-UserFixture -Name 'fine') `
                -Computer @(Get-ComputerFixture -Name 'UNREAD$' -Uac 0)
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdReversiblePassword | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^1 of 2 user and computer accounts could not'
            }
        }

        It 'is skipped when the user list holds a null entry' {
            $state = New-State -User @($null, (Get-UserFixture -Name 'fine'))
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdReversiblePassword | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^1 of 3 user and computer accounts could not'
            }
        }

        It 'does not need the enabled state to pass' {
            $state = New-State -User @(
                Get-UserFixture -Name 'unknown' -Enabled $null
                Get-UserFixture -Name 'fine'
            )
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdReversiblePassword | Should -Be $true
        }

        It 'reports an account with the flag whose enabled state was not returned' {
            $state = New-State -User @(Get-UserFixture -Name 'unknown' -Enabled $null -Uac 640)
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdReversiblePassword | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'Found 1 account' -and $Result -match 'unknown \|  \|'
            }
        }

        It 'fails and counts the accounts it could not assess when one is found' {
            $state = New-State -User @(
                Get-UserFixture -Name 'flagged' -Uac 640
                Get-UserFixture -Name 'unread' -Uac $null
            ) -Computer @(Get-ComputerFixture -Name 'UNREAD$' -Uac 0)
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdReversiblePassword | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'Found 1 account' -and
                $Result -match '2 of 3 user and computer accounts could not be assessed' -and
                $Result -match 'flagged' -and
                $Result -notmatch 'unread' -and
                $Result -notmatch 'UNREAD'
            }
        }
    }

    Context 'test cannot run' {
        It 'is skipped when the <Collection> list is empty' -ForEach @(
            @{ Collection = 'Users' }
            @{ Collection = 'Computers' }
        ) {
            $state = New-State -User @(Get-UserFixture -Name 'fine')
            $state.$Collection = @()
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdReversiblePassword | Should -Be $null

            $filter = [scriptblock]::Create(
                "`$SkippedBecause -eq 'Custom' -and `$SkippedCustomReason -match 'No $Collection'")
            Should -Invoke @detail -ParameterFilter $filter
        }

        It 'is skipped when the <Collection> collection was not returned' -ForEach @(
            @{ Collection = 'Users' }
            @{ Collection = 'Computers' }
        ) {
            $props = [ordered]@{ Users = @(); Computers = @() }
            $props[$Collection] = $null
            $state = [PSCustomObject]$props
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdReversiblePassword | Should -Be $null

            $filter = [scriptblock]::Create(
                "`$SkippedBecause -eq 'Custom' -and `$SkippedCustomReason -match '$Collection'")
            Should -Invoke @detail -ParameterFilter $filter
        }

        It 'lets the exception reach the engine when reading the AD state fails' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { throw 'LDAP bind failed' }

            { Test-MtAnssiAdReversiblePassword } | Should -Throw 'LDAP bind failed'
        }
    }

    Context 'account names come from the directory' {
        It 'escapes markdown in the account name' {
            $evil = '[click](https://evil.example)|x'
            $state = New-State -User @(Get-UserFixture -Name $evil -Uac 640)
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdReversiblePassword

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'Found 1 account' -and
                $Result -match [regex]::Escape('\[click\]\(') -and
                $Result -notmatch [regex]::Escape('[click](https://evil.example)') -and
                $Result -notmatch [regex]::Escape('evil.example)|x')
            }
        }
    }
}
