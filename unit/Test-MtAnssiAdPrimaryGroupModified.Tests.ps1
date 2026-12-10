BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    # A native test is not part of the module: define its function in the module scope so that
    # the mocks of the internal helpers apply, and call it through a proxy of the same name.
    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.061.ps1"
    InModuleScope Maester -Parameters @{ Path = $script:testFile; Name = 'Test-MtAnssiAdPrimaryGroupModified' } {
        param($Path, $Name)
        $text = (Get-Content -LiteralPath $Path -Raw) -replace "function $Name", "function script:$Name"
        Invoke-Expression $text
    }

    function Test-MtAnssiAdPrimaryGroupModified {
        InModuleScope Maester { Test-MtAnssiAdPrimaryGroupModified }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }
    $script:usersNote = 'User accounts are not assessed: Maester core does not collect their ' +
    'primaryGroupID.'

    function Get-UserFixture {
        param([string] $Name = 'alice', [object] $Group = 513)
        [PSCustomObject]@{
            DistinguishedName = "CN=$Name,OU=Users,DC=contoso,DC=com"
            Name              = $Name
            Enabled           = $true
            PrimaryGroupId    = $Group
        }
    }

    function Get-ComputerFixture {
        param(
            [string] $Name = 'PC1$',
            [object] $Group = 515,
            [object] $Uac = 4096,
            [object] $Enabled = $true,
            [string] $Domain = 'DC=contoso,DC=com'
        )
        [PSCustomObject]@{
            DistinguishedName  = "CN=$Name,CN=Computers,$Domain"
            Name               = $Name
            Enabled            = $Enabled
            PrimaryGroupId     = $Group
            UserAccountControl = $Uac
        }
    }

    # The users are in the state only to show that the test does not read them.
    function Use-Ad {
        param([AllowNull()] [object[]] $Computer, [AllowNull()] [object[]] $User = @())
        $state = [PSCustomObject]@{ Users = $User; Computers = $Computer }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdPrimaryGroupModified' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
    }

    Context 'verdict' {
        It 'passes when every computer has the default primary group of its type' {
            Use-Ad -Computer @(
                Get-ComputerFixture
                Get-ComputerFixture -Name 'DC1$' -Group 516 -Uac 532480
                Get-ComputerFixture -Name 'RO1$' -Group 521 -Uac 83890176
            )

            Test-MtAnssiAdPrimaryGroupModified | Should -Be $true
        }

        It 'fails for a computer whose primary group is Domain Admins' {
            Use-Ad -Computer @(Get-ComputerFixture -Group 512)

            Test-MtAnssiAdPrimaryGroupModified | Should -Be $false
        }

        It 'fails for a disabled computer' {
            Use-Ad -Computer @(Get-ComputerFixture -Group 512 -Enabled $false)

            Test-MtAnssiAdPrimaryGroupModified | Should -Be $false
        }

        It 'fails for a group ID below 1000' {
            Use-Ad -Computer @(Get-ComputerFixture -Group 999)

            Test-MtAnssiAdPrimaryGroupModified | Should -Be $false
        }

        It 'fails for a custom group, whatever its ID' {
            Use-Ad -Computer @(Get-ComputerFixture -Group 1105)

            Test-MtAnssiAdPrimaryGroupModified | Should -Be $false
        }

        It 'fails for a member server in the Domain Controllers group' {
            Use-Ad -Computer @(Get-ComputerFixture -Group 516 -Uac 4096)

            Test-MtAnssiAdPrimaryGroupModified | Should -Be $false
        }

        It 'fails for a read-only domain controller in the Domain Controllers group' {
            Use-Ad -Computer @(Get-ComputerFixture -Group 516 -Uac 83890176)

            Test-MtAnssiAdPrimaryGroupModified | Should -Be $false
        }

        It 'does not assess users, whatever their primary group' {
            Use-Ad -Computer @(Get-ComputerFixture) -User @(Get-UserFixture -Group 512)

            Test-MtAnssiAdPrimaryGroupModified | Should -Be $true
        }
    }

    Context 'result text' {
        It 'counts the computers and says users are not assessed when the test passes' {
            Use-Ad -Computer @(Get-ComputerFixture -Name 'a$'; Get-ComputerFixture -Name 'b$')

            $null = Test-MtAnssiAdPrimaryGroupModified

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^All 2 computer accounts have the default' -and
                $Result.EndsWith($usersNote)
            }
        }

        It 'lists the computers worst group first, then by name, with their details' {
            Use-Ad -Computer @(
                Get-ComputerFixture -Name 'zed$' -Group 512
                Get-ComputerFixture -Name 'ok$'
                Get-ComputerFixture -Name 'abe$' -Group 519 -Enabled $false
                Get-ComputerFixture -Name 'bob$' -Group 512
                Get-ComputerFixture -Name 'srv$' -Group 516
                Get-ComputerFixture -Name 'cust$' -Group 1105
            )

            $null = Test-MtAnssiAdPrimaryGroupModified

            Should -Invoke @detail -ParameterFilter {
                $text = $Result -replace '\\', ''
                $text -match '^5 of 6 computer accounts' -and
                $text -match [regex]::Escape($usersNote) -and
                $text -match ('(?s)bob\$ \| Computer \| True \| 512 \| 515 \|.*' +
                    'zed\$ \| Computer \| True \| 512 \|.*srv\$ \| Computer \| True \| 516 \|.*' +
                    'abe\$ \| Computer \| False \| 519 \|.*' +
                    'cust\$ \| Computer \| True \| 1105 \|') -and
                $text -notmatch '\| ok\$ \|'
            }
        }

        It 'escapes markdown in the account name' {
            Use-Ad -Computer @(Get-ComputerFixture -Name '[click](https://evil.example)|x' -Group 512)

            $null = Test-MtAnssiAdPrimaryGroupModified

            Should -Invoke @detail -ParameterFilter {
                $Result -notmatch [regex]::Escape('[click](https://evil.example)') -and
                $Result -notmatch [regex]::Escape('evil.example)|x')
            }
        }

        It 'shows the domain of the computer, read from its distinguished name' {
            Use-Ad -Computer @(
                Get-ComputerFixture -Name 'C1$' -Group 512 -Domain 'DC=child,DC=contoso,DC=com'
            )

            $null = Test-MtAnssiAdPrimaryGroupModified

            Should -Invoke @detail -ParameterFilter {
                ($Result -replace '\\', '') -match '\| child\.contoso\.com \| C1\$ \|'
            }
        }
    }

    Context 'data requested' {
        It 'reads the Computers category only' {
            Use-Ad -Computer @(Get-ComputerFixture)

            $null = Test-MtAnssiAdPrimaryGroupModified

            Should -Invoke Get-MtADDomainState -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                @($Categories).Count -eq 1 -and $Categories -contains 'Computers'
            }
        }
    }

    Context 'test cannot run' {
        It 'is skipped when the computers were <Label>' -ForEach @(
            @{ Label = 'not returned'; Computer = $null; Reason = 'Computers not returned' }
            @{ Label = 'empty'; Computer = @(); Reason = '^No Computers returned' }
            @{ Label = 'null entries only'; Computer = @($null); Reason = '^No Computers returned' }
        ) {
            Use-Ad -Computer $Computer -User @(Get-UserFixture)

            Test-MtAnssiAdPrimaryGroupModified | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match $Reason -and
                $SkippedCustomReason.EndsWith($usersNote)
            }
        }

        It 'lets the exception reach the engine when reading the AD state fails' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { throw 'LDAP bind failed' }

            { Test-MtAnssiAdPrimaryGroupModified } | Should -Throw 'LDAP bind failed'
        }
    }

    Context 'computers that cannot be assessed' {
        It 'is skipped, with the count, when nothing is found but <Label>' -ForEach @(
            @{ Label = 'a primary group ID was not read'; Group = $null; Uac = 4096 }
            @{ Label = 'a type was not read'; Group = 516; Uac = 0 }
        ) {
            Use-Ad -Computer @(
                Get-ComputerFixture
                Get-ComputerFixture -Name 'X$' -Group $Group -Uac $Uac
            )

            Test-MtAnssiAdPrimaryGroupModified | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^1 of 2 computer accounts could not be assessed' -and
                $SkippedCustomReason.EndsWith($usersNote)
            }
        }

        It 'fails, with the count, when a computer is found anyway' {
            Use-Ad -Computer @(
                Get-ComputerFixture -Group 512
                Get-ComputerFixture -Name 'X$' -Group $null
            )

            Test-MtAnssiAdPrimaryGroupModified | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^1 of 2 computer accounts have' -and
                $Result -match '1 of 2 computer accounts could not be assessed'
            }
        }

        It 'fails for a computer of unknown type in a group no computer has' {
            Use-Ad -Computer @(Get-ComputerFixture -Group 512 -Uac 0)

            Test-MtAnssiAdPrimaryGroupModified | Should -Be $false
        }
    }
}
