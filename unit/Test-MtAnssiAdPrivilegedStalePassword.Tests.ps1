BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPrivilegedFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.021.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdPrivilegedStalePassword {
        InModuleScope Maester { Test-MtAnssiAdPrivilegedStalePassword }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }

    function Get-User {
        param([string] $Name = 'alice', [string] $Rid = '1100', [object] $Days = 30)
        $set = if ($null -eq $Days) { $null } else { [datetime]::UtcNow.AddDays(-$Days) }
        Get-FixtureObject -Name $Name -Rid $Rid -Extra @{ PasswordLastSet = $set }
    }
}

Describe 'Test-MtAnssiAdPrivilegedStalePassword' {
    BeforeEach { Initialize-PrivilegedTest }

    Context 'verdict' {
        It 'passes when every privileged password changed in the last 3 years' {
            Use-PrivilegedAd -User @((Get-User -Days 1090), (Get-User -Name 'Admin1' -Rid '500'))

            Test-MtAnssiAdPrivilegedStalePassword | Should -Be $true
        }

        It 'fails for a privileged password older than 3 years' {
            Use-PrivilegedAd -User @(Get-User -Days 1100)

            Test-MtAnssiAdPrivilegedStalePassword | Should -Be $false
        }

        It 'fails for a disabled privileged account too' {
            $user = Get-User -Days 2000
            $user.Enabled = $false
            Use-PrivilegedAd -User @($user)

            Test-MtAnssiAdPrivilegedStalePassword | Should -Be $false
        }

        It 'fails for the built-in Administrator even outside the privileged groups' {
            Use-PrivilegedAd -User @((Get-User), (Get-User -Name 'Admin1' -Rid '500' -Days 1200))

            Test-MtAnssiAdPrivilegedStalePassword | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\| Admin1 \| User \| True \|' -and
                $Result -match '\| Built-in Administrator \\\(RID 500\\\) \|'
            }
        }

        It 'passes for an old password on an account that is not privileged' {
            Use-PrivilegedAd -User @((Get-User), (Get-User -Name 'Admin1' -Rid '500'),
                (Get-User -Name 'bob' -Rid '1101' -Days 3000))

            Test-MtAnssiAdPrivilegedStalePassword | Should -Be $true
        }
    }

    Context 'result text' {
        It 'counts the accounts, the built-in Administrator included, when it passes' {
            Use-PrivilegedAd -User @((Get-User), (Get-User -Name 'Admin1' -Rid '500')) `
                -Member @{ 'Domain Admins' = @('alice', 'Admin1') }

            Test-MtAnssiAdPrivilegedStalePassword

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'All 2 privileged accounts changed their password' -and
                $Result -match 'read by the pack as CONTOSO\\\\scanner'
            }
        }

        It 'lists the accounts with the date of their password' {
            Use-PrivilegedAd -User @(Get-User -Days 1500)

            Test-MtAnssiAdPrivilegedStalePassword

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 of 1 privileged accounts have not changed their password' -and
                $Result -match ('\| alice \| User \| True \| ' +
                    [datetime]::UtcNow.AddDays(-1500).ToString('yyyy-MM-dd'))
            }
        }
    }

    Context 'data that could not be read' {
        It 'is skipped when the password date of a privileged account was not read' {
            Use-PrivilegedAd -User @((Get-User -Days $null), (Get-User -Name 'Admin1' -Rid '500'))

            Test-MtAnssiAdPrivilegedStalePassword | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match '1 of 2 privileged accounts could not be assessed'
            }
        }

        It 'is skipped when the built-in Administrator was not returned' {
            Use-PrivilegedAd -User @(Get-User)

            Test-MtAnssiAdPrivilegedStalePassword | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'the built-in Administrator \(RID 500\) was not returned'
            }
        }

        It 'is skipped when the list of privileged accounts is incomplete' {
            Use-PrivilegedAd -User @((Get-User), (Get-User -Name 'Admin1' -Rid '500')) -Member @{
                'Domain Admins' = @('alice'); Administrators = @('CN=EA,CN=Users,DC=root,DC=com')
            }

            Test-MtAnssiAdPrivilegedStalePassword | Should -BeNullOrEmpty
        }

        It 'is skipped with the reason when the privileged accounts cannot be listed' {
            Use-PrivilegedAd -Group @(Get-FixtureObject -Name 'Administrators' -Rid 'S-1-5-32-544')

            Test-MtAnssiAdPrivilegedStalePassword | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'cannot be listed'
            }
        }
    }
}
