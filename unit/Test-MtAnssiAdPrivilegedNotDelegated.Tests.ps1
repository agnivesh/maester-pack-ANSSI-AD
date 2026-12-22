BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPrivilegedFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.112.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdPrivilegedNotDelegated {
        InModuleScope Maester { Test-MtAnssiAdPrivilegedNotDelegated }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }
    $script:notDelegated = 512 + 0x100000

    function Get-User {
        param(
            [string] $Name = 'alice',
            [string] $Rid = '1100',
            [object] $Uac = $script:notDelegated,
            [bool] $Enabled = $true
        )
        Get-FixtureObject -Name $Name -Rid $Rid -Extra @{
            UserAccountControl = $Uac; Enabled = $Enabled
        }
    }

    function Get-Admin {
        param([object] $Uac = $script:notDelegated)
        Get-User -Name 'Administrator' -Rid '500' -Uac $Uac
    }
}

Describe 'Test-MtAnssiAdPrivilegedNotDelegated' {
    BeforeEach { Initialize-PrivilegedTest }

    Context 'verdict' {
        It 'passes when all privileged users have NOT_DELEGATED' {
            Use-PrivilegedAd -User @((Get-User), (Get-Admin))

            Test-MtAnssiAdPrivilegedNotDelegated | Should -Be $true
        }

        It 'fails when a privileged user lacks NOT_DELEGATED' {
            Use-PrivilegedAd -User @((Get-User -Uac 512), (Get-Admin))

            Test-MtAnssiAdPrivilegedNotDelegated | Should -Be $false
        }

        It 'fails for a disabled privileged user lacking NOT_DELEGATED' {
            Use-PrivilegedAd -User @(
                (Get-User -Uac 514 -Enabled $false), (Get-Admin))

            Test-MtAnssiAdPrivilegedNotDelegated | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\| alice \| User \| False \|'
            }
        }

        It 'fails when built-in Administrator is removed from groups and lacks flag' {
            Use-PrivilegedAd -User @((Get-User), (Get-Admin -Uac 512)) `
                -Member @{ 'Domain Admins' = @('alice') }

            Test-MtAnssiAdPrivilegedNotDelegated | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\| Administrator \| User \|' -and
                $Result -match 'Built-in Administrator \\\(RID 500\\\)'
            }
        }

        It 'passes when only a non-privileged user lacks NOT_DELEGATED' {
            Use-PrivilegedAd -User @(
                (Get-User), (Get-Admin), (Get-User -Name 'bob' -Rid '1101' -Uac 512))

            Test-MtAnssiAdPrivilegedNotDelegated | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -notmatch 'bob'
            }
        }

        It 'excludes computer accounts and domain controllers without NOT_DELEGATED' {
            $dc = Get-FixtureObject -Name 'DC1' -Rid '1001' -Extra @{
                PrimaryGroupId = 516; UserAccountControl = 0x82000
            }
            $srv = Get-FixtureObject -Name 'SRV1' -Rid '1300' -Extra @{
                PrimaryGroupId = 515; UserAccountControl = 4096
            }
            Use-PrivilegedAd -User @((Get-User), (Get-Admin)) -Computer @($dc, $srv) `
                -Member @{ 'Domain Admins' = @('alice', 'SRV1') }

            Test-MtAnssiAdPrivilegedNotDelegated | Should -Be $true
        }

        It 'excludes krbtgt (RID 502) and genuine RODC krbtgt accounts without NOT_DELEGATED' {
            $krbtgt = Get-User -Name 'krbtgt' -Rid '502' -Uac 514 -Enabled $false
            $rodcKdc = Get-FixtureObject -Name 'krbtgt_12345' -Rid '1400' -Extra @{
                UserAccountControl         = 514
                Enabled                    = $false
                'msDS-SecondaryKrbTgtNumber' = 12345
            }
            Use-PrivilegedAd -User @((Get-User), (Get-Admin), $krbtgt, $rodcKdc) `
                -Member @{ 'Domain Admins' = @('alice', 'krbtgt', 'krbtgt_12345') }
            Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
                $Attribute -contains 'msDS-SecondaryKrbTgtNumber'
            } -MockWith { @() }

            Test-MtAnssiAdPrivilegedNotDelegated | Should -Be $true
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 `
                -Exactly -ParameterFilter { $Attribute -contains 'msDS-SecondaryKrbTgtNumber' }
        }

        It 'excludes an RODC krbtgt account confirmed by LDAP msDS-SecondaryKrbTgtNumber' {
            $rodcKdc = Get-User -Name 'krbtgt_12345' -Rid '1400' -Uac 514 -Enabled $false
            Use-PrivilegedAd -User @((Get-User), (Get-Admin), $rodcKdc) `
                -Member @{ 'Domain Admins' = @('alice', 'krbtgt_12345') }
            Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
                $Attribute -contains 'msDS-SecondaryKrbTgtNumber'
            } -MockWith {
                [PSCustomObject]@{
                    DistinguishedName = 'CN=krbtgt_12345,CN=Users,DC=contoso,DC=com'
                    Attribute         = @{ 'msDS-SecondaryKrbTgtNumber' = @('12345') }
                }
            }

            Test-MtAnssiAdPrivilegedNotDelegated | Should -Be $true
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 `
                -Exactly -ParameterFilter { $Attribute -contains 'msDS-SecondaryKrbTgtNumber' }
        }

        It 'flags an ordinary user with a numeric krbtgt_ name and no KDC number' {
            $user = Get-User -Name 'krbtgt_2024' -Rid '1101' -Uac 512
            Use-PrivilegedAd -User @((Get-User), (Get-Admin), $user) `
                -Member @{ 'Domain Admins' = @('alice', 'krbtgt_2024') }
            Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
                $Attribute -contains 'msDS-SecondaryKrbTgtNumber'
            } -MockWith { @() }

            Test-MtAnssiAdPrivilegedNotDelegated | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\| krbtgt\\_2024 \|'
            }
        }

        It 'flags a numeric krbtgt_ account when msDS-SecondaryKrbTgtNumber cannot be read' {
            $user = Get-User -Name 'krbtgt_2024' -Rid '1101' -Uac 512
            Use-PrivilegedAd -User @((Get-User), (Get-Admin), $user) `
                -Member @{ 'Domain Admins' = @('alice', 'krbtgt_2024') }
            Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
                $Attribute -contains 'msDS-SecondaryKrbTgtNumber'
            } -MockWith { throw 'LDAP unavailable' }

            Test-MtAnssiAdPrivilegedNotDelegated | Should -Be $false
        }

        It 'excludes a renamed RID 502 account without NOT_DELEGATED' {
            $renamed = Get-User -Name 'kdc-old' -Rid '502' -Uac 514 -Enabled $false
            Use-PrivilegedAd -User @((Get-User), (Get-Admin), $renamed) `
                -Member @{ 'Domain Admins' = @('alice', 'kdc-old') }

            Test-MtAnssiAdPrivilegedNotDelegated | Should -Be $true
        }

        It 'still flags a regular account whose name starts with krbtgt' {
            $svc = Get-User -Name 'krbtgt_svc' -Rid '1401' -Uac 512
            Use-PrivilegedAd -User @((Get-User), (Get-Admin), $svc) `
                -Member @{ 'Domain Admins' = @('alice', 'krbtgt_svc') }

            Test-MtAnssiAdPrivilegedNotDelegated | Should -Be $false
        }
    }

    Context 'result text' {
        It 'counts the accounts and names the identity when it passes' {
            Use-PrivilegedAd -User @((Get-User), (Get-Admin))

            Test-MtAnssiAdPrivilegedNotDelegated

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'All 2 privileged user accounts' -and
                $Result -match 'read by the pack as CONTOSO\\\\scanner'
            }
        }

        It 'lists the failing account in a markdown table with escaping' {
            Use-PrivilegedAd -User @(
                (Get-User -Name 'al_ice' -Uac 512), (Get-Admin)) `
                -Member @{ 'Domain Admins' = @('al_ice') }

            Test-MtAnssiAdPrivilegedNotDelegated | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 of 2 privileged user accounts' -and
                $Result -match '\| al\\_ice \| User \| True \|' -and
                $Result -match '\| Domain Admins \|$'
            }
        }
    }

    Context 'data that could not be read' {
        It 'is skipped when built-in Administrator (RID 500) is missing from Users' {
            Use-PrivilegedAd -User @(Get-User)

            Test-MtAnssiAdPrivilegedNotDelegated | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'RID 500.*not returned'
            }
        }

        It 'is skipped when userAccountControl is <Label> on a privileged user' -ForEach @(
            @{ Label = 'null'; Uac = $null }
            @{ Label = 'zero'; Uac = 0 }
        ) {
            Use-PrivilegedAd -User @((Get-User -Uac $Uac), (Get-Admin))

            Test-MtAnssiAdPrivilegedNotDelegated | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match '1 of 2 privileged user accounts could not be assessed'
            }
        }

        It 'fails beside a privileged user whose userAccountControl was not read' {
            $users = @(
                (Get-User -Uac 512),
                (Get-User -Name 'bob' -Rid '1101' -Uac $null),
                (Get-Admin)
            )
            Use-PrivilegedAd -User $users -Member @{
                'Domain Admins' = @('alice', 'bob')
            }

            Test-MtAnssiAdPrivilegedNotDelegated | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 of 3 privileged user accounts could not be assessed'
            }
        }

        It 'is skipped when the list of privileged accounts is incomplete' {
            Use-PrivilegedAd -User @((Get-User), (Get-Admin)) -Member @{
                'Domain Admins' = @('alice')
                Administrators  = @('CN=EA,CN=Users,DC=root,DC=com')
            }

            Test-MtAnssiAdPrivilegedNotDelegated | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'may be incomplete'
            }
        }

        It 'is skipped with the reason when privileged accounts cannot be listed' {
            Use-PrivilegedAd -Group @(
                Get-FixtureObject -Name 'Administrators' -Rid 'S-1-5-32-544')

            Test-MtAnssiAdPrivilegedNotDelegated | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'cannot be listed'
            }
        }

        It 'is skipped when Maester returns no state' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { $null }

            Test-MtAnssiAdPrivilegedNotDelegated | Should -BeNullOrEmpty
        }
    }

    Context 'data requested' {
        It 'asks Maester for the domain, accounts, groups and configuration' {
            Use-PrivilegedAd -User @((Get-User), (Get-Admin))

            Test-MtAnssiAdPrivilegedNotDelegated

            Should -Invoke Get-MtADDomainState -ModuleName Maester -ParameterFilter {
                ($Categories -join ',') -eq 'Domain,Users,Computers,Groups,Configuration'
            }
        }
    }
}
