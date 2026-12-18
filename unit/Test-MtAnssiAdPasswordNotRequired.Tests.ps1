BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.106.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdPasswordNotRequired {
        InModuleScope Maester { Test-MtAnssiAdPasswordNotRequired }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }

    # Decimal values: a hexadecimal literal bound to [object] keeps its text.
    # 512 NORMAL_ACCOUNT, 544 adds PASSWD_NOTREQD (0x20), 546 also ACCOUNTDISABLE (0x2),
    # 2080 is the default of a trust account (0x800 + 0x20).
    function Get-UserFixture {
        param(
            [string] $Name = 'user',
            [AllowNull()] [object] $Uac = 512
        )
        [PSCustomObject]@{
            SamAccountName     = $Name
            UserAccountControl = $Uac
            PasswordLastSet    = [datetime]::new(2026, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)
            LastLogonDate      = $null
        }
    }

    # 4096 WORKSTATION_TRUST_ACCOUNT, 4128 adds 0x20, 532480 is a domain controller.
    function Get-ComputerFixture {
        param(
            [string] $Name = 'PC1$',
            [AllowNull()] [object] $Uac = 4096
        )
        Get-UserFixture -Name $Name -Uac $Uac
    }

    function Use-State {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', '',
            Justification = 'The mock uses the parameters through GetNewClosure.')]
        param(
            [AllowNull()] [object[]] $User = @(Get-UserFixture -Name 'fine'),
            [AllowNull()] [object[]] $Computer = @(Get-ComputerFixture -Name 'FINEPC$'),
            [string] $ListObjectGap = '',
            [string] $ListObjectNote = ''
        )
        $state = [PSCustomObject]@{
            Users         = $User
            Computers     = $Computer
            Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
        }
        $listObject = [PSCustomObject]@{ Gap = $ListObjectGap; Note = $ListObjectNote }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
        Mock Get-MtAnssiAdListObjectGap -ModuleName Maester -MockWith (
            { $listObject }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdPasswordNotRequired' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
    }

    Context 'verdict for one account' {
        It '<Name>' -ForEach @(
            @{ Name = 'fails for an enabled user with the flag'
                Kind = 'User'; Uac = 544; Expected = $false }
            @{ Name = 'passes for an enabled user without it'
                Kind = 'User'; Uac = 512; Expected = $true }
            @{ Name = 'passes for a disabled user with the flag (the Guest default)'
                Kind = 'User'; Uac = 546; Expected = $true }
            @{ Name = 'passes for the trust account default (0x820)'
                Kind = 'User'; Uac = 2080; Expected = $true }
            @{ Name = 'fails for an enabled computer with the flag'
                Kind = 'Computer'; Uac = 4128; Expected = $false }
            @{ Name = 'fails for an enabled domain controller with the flag'
                Kind = 'Computer'; Uac = 532512; Expected = $false }
            @{ Name = 'passes for a default domain controller'
                Kind = 'Computer'; Uac = 532480; Expected = $true }
            @{ Name = 'passes for a disabled computer with the flag'
                Kind = 'Computer'; Uac = 4130; Expected = $true }
        ) {
            if ($Kind -eq 'User') {
                Use-State -User @((Get-UserFixture -Name 'subject' -Uac $Uac))
            } else {
                Use-State -Computer @((Get-ComputerFixture -Name 'SUBJECT$' -Uac $Uac))
            }

            Test-MtAnssiAdPasswordNotRequired | Should -Be $Expected
        }

        It 'reads the Users, Computers and Configuration categories of the AD state' {
            Use-State

            $null = Test-MtAnssiAdPasswordNotRequired

            Should -Invoke Get-MtADDomainState -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                @($Categories).Count -eq 3 -and $Categories -contains 'Users' -and
                $Categories -contains 'Computers' -and $Categories -contains 'Configuration'
            }
        }
    }

    Context 'the result' {
        BeforeEach {
            Use-State -User @(
                Get-UserFixture -Name 'emptypw' -Uac 544
                Get-UserFixture -Name 'guest' -Uac 546
                Get-UserFixture -Name 'trust' -Uac 2080
                Get-UserFixture -Name 'fine'
            ) -Computer @(
                Get-ComputerFixture -Name 'PRESTAGED$' -Uac 4128
                Get-ComputerFixture -Name 'DC1$' -Uac 532512
            )
        }

        It 'lists the enabled accounts with the flag and no other' {
            $null = Test-MtAnssiAdPasswordNotRequired

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'Found 3 enabled account\(s\)' -and
                $Result -match '\| Type \| Account \|' -and
                $Result -match 'User \| emptypw \|' -and
                $Result -match 'Computer \| PRESTAGED\$ \|' -and
                $Result -match 'Domain controller \| DC1\$ \|' -and
                $Result -notmatch 'guest' -and $Result -notmatch 'trust' -and
                $Result -notmatch 'fine'
            }
        }

        It 'calls a read-only domain controller a domain controller' {
            Use-State -Computer @((Get-ComputerFixture -Name 'RODC1$' -Uac 67112992))

            $null = Test-MtAnssiAdPasswordNotRequired

            Should -Invoke @detail -ParameterFilter { $Result -match 'Domain controller \| RODC1' }
        }

        It 'says that the flag permits an empty password and does not prove one' {
            $null = Test-MtAnssiAdPasswordNotRequired

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'permits an empty password' -and
                $Result -match 'does not show that the password is empty'
            }
        }
    }

    Context 'accounts that cannot be assessed' {
        It 'is skipped when <Kind> has no userAccountControl' -ForEach @(
            @{ Kind = 'a user with a null value'; Uac = $null }
            @{ Kind = 'a user with the value 0'; Uac = 0 }
        ) {
            Use-State -User @((Get-UserFixture -Name 'unread' -Uac $Uac),
                (Get-UserFixture -Name 'fine'))

            Test-MtAnssiAdPasswordNotRequired | Should -Be $null
            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^1 of 3 user and computer accounts could not'
            }
        }

        It 'is skipped when a computer userAccountControl was not read' {
            Use-State -Computer @((Get-ComputerFixture -Name 'UNREAD$' -Uac 0))

            Test-MtAnssiAdPasswordNotRequired | Should -Be $null
        }

        It 'is skipped when the user list holds a null entry' {
            Use-State -User @($null, (Get-UserFixture -Name 'fine'))

            Test-MtAnssiAdPasswordNotRequired | Should -Be $null
        }

        It 'fails for a finding and counts the accounts it could not assess' {
            Use-State -User @(
                Get-UserFixture -Name 'flagged' -Uac 544
                Get-UserFixture -Name 'unread' -Uac $null
            )

            Test-MtAnssiAdPasswordNotRequired | Should -Be $false
            Should -Invoke @detail -ParameterFilter {
                $Result -match '1 of 3 user and computer accounts could not be assessed' -and
                $Result -match 'flagged' -and $Result -notmatch 'unread'
            }
        }
    }

    Context 'List Object mode' {
        It 'is skipped when List Object mode may hide an account and none is found' {
            Use-State -ListObjectGap 'List Object mode may be on.'

            Test-MtAnssiAdPasswordNotRequired | Should -Be $null
            Should -Invoke @detail -ParameterFilter {
                $SkippedCustomReason -match 'List Object mode'
            }
        }

        It 'fails for a finding and gives the doubt' {
            Use-State -ListObjectGap 'List Object mode may be on.' -User @(
                Get-UserFixture -Name 'flagged' -Uac 544)

            Test-MtAnssiAdPasswordNotRequired | Should -Be $false
            Should -Invoke @detail -ParameterFilter {
                $Result -match 'flagged' -and $Result -match 'List Object mode'
            }
        }

        It 'passes with the note when dSHeuristics returned no value' {
            Use-State -ListObjectNote 'The attribute dSHeuristics returned no value.'

            Test-MtAnssiAdPasswordNotRequired | Should -Be $true
            Should -Invoke @detail -ParameterFilter { $Result -match 'dSHeuristics returned' }
        }
    }

    Context 'test cannot run' {
        It 'is skipped when the <Collection> list is empty' -ForEach @(
            @{ Collection = 'Users' }
            @{ Collection = 'Computers' }
        ) {
            Use-State
            $state = [PSCustomObject]@{
                Users     = @(Get-UserFixture)
                Computers = @(Get-ComputerFixture)
            }
            $state.$Collection = @()
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdPasswordNotRequired | Should -Be $null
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

            Test-MtAnssiAdPasswordNotRequired | Should -Be $null
        }

        It 'lets the exception reach the engine when reading the AD state fails' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { throw 'LDAP bind failed' }

            { Test-MtAnssiAdPasswordNotRequired } | Should -Throw 'LDAP bind failed'
        }
    }

    Context 'account names come from the directory' {
        It 'escapes markdown in the account name' {
            $evil = '[click](https://evil.example)|x'
            Use-State -User @(Get-UserFixture -Name $evil -Uac 544)

            $null = Test-MtAnssiAdPasswordNotRequired

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'Found 1 enabled account' -and
                $Result -match [regex]::Escape('\[click\]\(') -and
                $Result -notmatch [regex]::Escape('[click](https://evil.example)')
            }
        }
    }
}
