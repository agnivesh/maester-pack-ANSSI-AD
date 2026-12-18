BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPrivilegedFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.080.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdPrivilegedLogonScript {
        InModuleScope Maester { Test-MtAnssiAdPrivilegedLogonScript }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }

    function Get-User {
        param(
            [string] $Name = 'alice',
            [AllowNull()] [object] $ScriptPath = '',
            [bool] $Enabled = $true
        )
        Get-FixtureObject -Name $Name -Rid '1100' -Extra @{
            ScriptPath = $ScriptPath; Enabled = $Enabled }
    }
}

Describe 'Test-MtAnssiAdPrivilegedLogonScript' {
    BeforeEach { Initialize-PrivilegedTest }

    Context 'verdict' {
        It 'passes when no privileged user has a logon script' {
            Use-PrivilegedAd -User @(Get-User)

            Test-MtAnssiAdPrivilegedLogonScript | Should -Be $true
        }

        It 'fails for a privileged user with a scriptPath' {
            Use-PrivilegedAd -User @(Get-User -ScriptPath 'logon.bat')

            Test-MtAnssiAdPrivilegedLogonScript | Should -Be $false
        }

        It 'fails for a disabled privileged user too' {
            Use-PrivilegedAd -User @(Get-User -ScriptPath 'logon.bat' -Enabled $false)

            Test-MtAnssiAdPrivilegedLogonScript | Should -Be $false
        }

        It 'passes when only a user outside the privileged groups has a scriptPath' {
            Use-PrivilegedAd -User @((Get-User), (Get-User -Name 'bob' -ScriptPath 'x.cmd'))

            Test-MtAnssiAdPrivilegedLogonScript | Should -Be $true
        }

        It 'takes a blank scriptPath as not set' {
            Use-PrivilegedAd -User @(Get-User -ScriptPath '   ')

            Test-MtAnssiAdPrivilegedLogonScript | Should -Be $true
        }

        It 'does not judge computer accounts' {
            $computer = Get-FixtureObject -Name 'SRV1' -Rid '1300' -Extra @{
                PrimaryGroupId = 512; UserAccountControl = 4096; ScriptPath = 'x.cmd' }
            Use-PrivilegedAd -User @(Get-User) -Computer @($computer)

            Test-MtAnssiAdPrivilegedLogonScript | Should -Be $true
        }
    }

    Context 'result text' {
        It 'counts the users, names the identity and the limit when it passes' {
            Use-PrivilegedAd -User @(Get-User)

            Test-MtAnssiAdPrivilegedLogonScript

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'None of the 1 privileged user accounts has a logon script' -and
                $Result -match 'read by the pack as CONTOSO\\\\scanner' -and
                $Result -match 'cannot be told from a scriptPath the identity cannot read'
            }
        }

        It 'lists the script and the account, escaped' {
            Use-PrivilegedAd -User @(Get-User -Name 'al_ice' -ScriptPath '\\srv\netlogon\a_b.bat') `
                -Member @{ 'Domain Admins' = @('al_ice') }

            Test-MtAnssiAdPrivilegedLogonScript

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 of 1 privileged user accounts have a logon script' -and
                $Result -match '\| al\\_ice \| User \| True \| \\\\\\\\srv\\\\netlogon\\\\a\\_b'
            }
        }
    }

    Context 'data that could not be read' {
        It 'is skipped when the scriptPath of a privileged user was not returned' {
            Use-PrivilegedAd -User @(Get-User -ScriptPath $null)

            Test-MtAnssiAdPrivilegedLogonScript | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match '1 of 1 privileged user accounts could not be assessed'
            }
        }

        It 'fails beside a privileged user whose scriptPath was not returned' {
            $users = @((Get-User -ScriptPath 'a.bat'), (Get-User -Name 'bob' -ScriptPath $null))
            Use-PrivilegedAd -User $users -Member @{ 'Domain Admins' = @('alice', 'bob') }

            Test-MtAnssiAdPrivilegedLogonScript | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 of 2 privileged user accounts could not be assessed'
            }
        }

        It 'is skipped when the list of privileged accounts is incomplete' {
            Use-PrivilegedAd -User @(Get-User) -Member @{
                'Domain Admins' = @('alice'); Administrators = @('CN=EA,CN=Users,DC=root,DC=com')
            }

            Test-MtAnssiAdPrivilegedLogonScript | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'may be incomplete'
            }
        }

        It 'fails with the note when the list is incomplete but a script is found' {
            Use-PrivilegedAd -User @(Get-User -ScriptPath 'a.bat') -Member @{
                'Domain Admins' = @('alice'); Administrators = @('CN=EA,CN=Users,DC=root,DC=com')
            }

            Test-MtAnssiAdPrivilegedLogonScript | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter { $Result -match 'may be incomplete' }
        }

        It 'is skipped with the reason when the privileged accounts cannot be listed' {
            Use-PrivilegedAd -Group @(Get-FixtureObject -Name 'Administrators' -Rid 'S-1-5-32-544')

            Test-MtAnssiAdPrivilegedLogonScript | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'cannot be listed'
            }
        }

        It 'is skipped when Maester returns no state' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { $null }

            Test-MtAnssiAdPrivilegedLogonScript | Should -BeNullOrEmpty
        }
    }

    Context 'data requested' {
        It 'asks Maester for the domain, accounts, groups and configuration' {
            Use-PrivilegedAd

            Test-MtAnssiAdPrivilegedLogonScript

            Should -Invoke Get-MtADDomainState -ModuleName Maester -ParameterFilter {
                ($Categories -join ',') -eq 'Domain,Users,Computers,Groups,Configuration'
            }
        }
    }
}
