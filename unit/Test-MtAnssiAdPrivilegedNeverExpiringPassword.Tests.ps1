BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPrivilegedFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.015.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdPrivilegedNeverExpiringPassword {
        InModuleScope Maester { Test-MtAnssiAdPrivilegedNeverExpiringPassword }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }

    function Get-User {
        param([string] $Name = 'alice', [object] $Uac = 512, [bool] $Enabled = $true)
        Get-FixtureObject -Name $Name -Rid '1100' -Extra @{
            UserAccountControl = $Uac; Enabled = $Enabled }
    }
}

Describe 'Test-MtAnssiAdPrivilegedNeverExpiringPassword' {
    BeforeEach { Initialize-PrivilegedTest }

    Context 'verdict' {
        It 'passes when no privileged account has a password that never expires' {
            Use-PrivilegedAd -User @(Get-User)

            Test-MtAnssiAdPrivilegedNeverExpiringPassword | Should -Be $true
        }

        It 'fails for a privileged user with DONT_EXPIRE_PASSWORD' {
            Use-PrivilegedAd -User @(Get-User -Uac (512 + 0x10000))

            Test-MtAnssiAdPrivilegedNeverExpiringPassword | Should -Be $false
        }

        It 'fails for a disabled privileged user too' {
            Use-PrivilegedAd -User @(Get-User -Uac (514 + 0x10000) -Enabled $false)

            Test-MtAnssiAdPrivilegedNeverExpiringPassword | Should -Be $false
        }

        It 'fails for a computer privileged through its primary group' {
            $computer = Get-FixtureObject -Name 'SRV1' -Rid '1300' -Extra @{
                PrimaryGroupId = 512; UserAccountControl = 4096 + 0x10000 }
            Use-PrivilegedAd -Computer @($computer)

            Test-MtAnssiAdPrivilegedNeverExpiringPassword | Should -Be $false
        }

        It 'passes for an account with the flag that is not privileged' {
            Use-PrivilegedAd -User @((Get-User), (Get-User -Name 'bob' -Uac (512 + 0x10000)))

            Test-MtAnssiAdPrivilegedNeverExpiringPassword | Should -Be $true
        }
    }

    Context 'result text' {
        It 'counts the accounts and names the identity when it passes' {
            Use-PrivilegedAd -User @(Get-User)

            Test-MtAnssiAdPrivilegedNeverExpiringPassword

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'None of the 1 privileged accounts' -and
                $Result -match 'read by the pack as CONTOSO\\\\scanner'
            }
        }

        It 'lists the accounts with their type, state and groups, escaped' {
            Use-PrivilegedAd -User @(Get-User -Name 'al_ice' -Uac (514 + 0x10000) -Enabled $false) `
                -Member @{ 'Domain Admins' = @('al_ice') }

            Test-MtAnssiAdPrivilegedNeverExpiringPassword

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 of 1 privileged accounts have a password that never expires' -and
                $Result -match '\| al\\_ice \| User \| False \|' -and
                $Result -match '\| Password last set \| Last logon \| Privileged through \|' -and
                $Result -match '\| al\\_ice \| User \| False \| \d{4}-\d{2}-\d{2} \| \d{4}-\d{2}-\d{2} \| Domain Admins \|$' -and
                $Result -match '\| Domain Admins \|$'
            }
        }
    }

    Context 'data that could not be read' {
        It 'is skipped when the flags of a privileged account were not read' {
            Use-PrivilegedAd -User @(Get-User -Uac $null)

            Test-MtAnssiAdPrivilegedNeverExpiringPassword | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match '1 of 1 privileged accounts could not be assessed'
            }
        }

        It 'fails beside a privileged account whose flags were not read' {
            $users = @((Get-User -Uac (512 + 0x10000)), (Get-User -Name 'bob' -Uac $null))
            Use-PrivilegedAd -User $users `
                -Member @{ 'Domain Admins' = @('alice', 'bob') }

            Test-MtAnssiAdPrivilegedNeverExpiringPassword | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 of 2 privileged accounts could not be assessed'
            }
        }

        It 'is skipped when the list of privileged accounts is incomplete' {
            Use-PrivilegedAd -User @(Get-User) -Member @{
                'Domain Admins' = @('alice'); Administrators = @('CN=EA,CN=Users,DC=root,DC=com')
            }

            Test-MtAnssiAdPrivilegedNeverExpiringPassword | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'may be incomplete'
            }
        }

        It 'fails with the note when the list is incomplete but an account is found' {
            Use-PrivilegedAd -User @(Get-User -Uac (512 + 0x10000)) -Member @{
                'Domain Admins' = @('alice'); Administrators = @('CN=EA,CN=Users,DC=root,DC=com')
            }

            Test-MtAnssiAdPrivilegedNeverExpiringPassword | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter { $Result -match 'may be incomplete' }
        }

        It 'is skipped with the reason when the privileged accounts cannot be listed' {
            Use-PrivilegedAd -Group @(Get-FixtureObject -Name 'Administrators' -Rid 'S-1-5-32-544')

            Test-MtAnssiAdPrivilegedNeverExpiringPassword | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'cannot be listed'
            }
        }

        It 'is skipped when Maester returns no state' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { $null }

            Test-MtAnssiAdPrivilegedNeverExpiringPassword | Should -BeNullOrEmpty
        }
    }

    Context 'data requested' {
        It 'asks Maester for the domain, accounts, groups and configuration' {
            Use-PrivilegedAd

            Test-MtAnssiAdPrivilegedNeverExpiringPassword

            Should -Invoke Get-MtADDomainState -ModuleName Maester -ParameterFilter {
                ($Categories -join ',') -eq 'Domain,Users,Computers,Groups,Configuration'
            }
        }
    }
}
