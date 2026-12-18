BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.076.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdBuiltInAdministratorRecentLogon {
        InModuleScope Maester { Test-MtAnssiAdBuiltInAdministratorRecentLogon }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }

    function Get-UserFixture {
        param(
            [string] $Name = 'Administrator',
            [string] $Rid = '500',
            [string] $Domain = 'S-1-5-21-1-2-3',
            [AllowNull()] [Nullable[bool]] $Enabled = $true,
            [AllowNull()] [Nullable[double]] $DaysAgo = 90
        )
        $logon = if ($null -eq $DaysAgo) { $null } else { [datetime]::UtcNow.AddDays(-$DaysAgo) }
        [PSCustomObject]@{
            SamAccountName    = $Name
            DistinguishedName = "CN=$Name,CN=Users,DC=contoso,DC=com"
            Sid               = [PSCustomObject]@{ Value = "$Domain-$Rid" }
            Enabled           = $Enabled
            LastLogonDate     = $logon
        }
    }

    function Use-Domain {
        param(
            [AllowNull()] [object[]] $User,
            [AllowNull()] [object] $DomainSid = 'S-1-5-21-1-2-3'
        )
        $domain = [PSCustomObject]@{ DomainSID = [PSCustomObject]@{ Value = $DomainSid } }
        $state = [PSCustomObject]@{ Domain = $domain; Users = $User }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdBuiltInAdministratorRecentLogon' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
    }

    Context 'age of lastLogonTimestamp' {
        It '<Name>' -ForEach @(
            @{ Name = 'passes when the last logon is 60 days old'; Days = 60; Expected = $true }
            @{ Name = 'passes when the last logon is 31 days old'; Days = 31; Expected = $true }
            @{ Name = 'fails when the last logon is 29 days old'; Days = 29; Expected = $false }
            @{ Name = 'fails when the last logon is yesterday'; Days = 1; Expected = $false }
            @{ Name = 'fails when the last logon lies in the future'; Days = -2; Expected = $false }
        ) {
            Use-Domain -User @(Get-UserFixture -DaysAgo $Days)

            Test-MtAnssiAdBuiltInAdministratorRecentLogon | Should -Be $Expected
        }

        It 'finds the account by its SID when it was renamed' {
            Use-Domain -User @(
                Get-UserFixture -Name 'alice' -Rid '1100' -DaysAgo 1
                Get-UserFixture -Name 'breakglass' -DaysAgo 2)

            Test-MtAnssiAdBuiltInAdministratorRecentLogon | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter { $Result -match 'breakglass' }
        }

        It 'does not take an account named Administrator without RID 500' {
            Use-Domain -User @(
                Get-UserFixture -DaysAgo 90
                Get-UserFixture -Name 'Administrator2' -Rid '1105' -DaysAgo 1)

            Test-MtAnssiAdBuiltInAdministratorRecentLogon | Should -Be $true
        }

        It 'does not take a RID 500 of another domain' {
            Use-Domain -User @(
                Get-UserFixture -DaysAgo 90
                Get-UserFixture -Name 'other' -Domain 'S-1-5-21-9-9-9' -DaysAgo 1)

            Test-MtAnssiAdBuiltInAdministratorRecentLogon | Should -Be $true
        }

        It 'fails for a disabled account with a recent logon and shows the state' {
            Use-Domain -User @(Get-UserFixture -Enabled $false -DaysAgo 3)

            Test-MtAnssiAdBuiltInAdministratorRecentLogon | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\| Administrator \| False \|'
            }
        }
    }

    Context 'no lastLogonTimestamp' {
        It 'passes when the attribute is readable on other users' {
            Use-Domain -User @(
                Get-UserFixture -DaysAgo $null
                Get-UserFixture -Name 'alice' -Rid '1100' -DaysAgo 5)

            Test-MtAnssiAdBuiltInAdministratorRecentLogon | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'has no lastLogonTimestamp'
            }
        }

        It 'is skipped when no user shows the attribute' {
            Use-Domain -User @(
                Get-UserFixture -DaysAgo $null
                Get-UserFixture -Name 'alice' -Rid '1100' -DaysAgo $null)

            Test-MtAnssiAdBuiltInAdministratorRecentLogon | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'cannot be told from one that was not read'
            }
        }
    }

    Context 'result text' {
        It 'gives the date, the limits of the attribute and the S4U2self hint when it fails' {
            Use-Domain -User @(Get-UserFixture -DaysAgo 2)

            Test-MtAnssiAdBuiltInAdministratorRecentLogon

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 built-in administrator account' -and
                $Result -match '14 days' -and $Result -match 'S4U2self'
            }
        }

        It 'gives the limits of the attribute when it passes' {
            Use-Domain -User @(Get-UserFixture -DaysAgo 80)

            Test-MtAnssiAdBuiltInAdministratorRecentLogon

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '14 days' -and $Result -match 'S4U2self'
            }
        }
    }

    Context 'data that could not be read' {
        It 'is skipped when the users were not returned' {
            Use-Domain -User $null

            Test-MtAnssiAdBuiltInAdministratorRecentLogon | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'Users not returned'
            }
        }

        It 'is skipped when the SID of the domain is not known' {
            Use-Domain -User @(Get-UserFixture) -DomainSid 'not a sid'

            Test-MtAnssiAdBuiltInAdministratorRecentLogon | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'SID of the domain is not known'
            }
        }

        It 'is skipped when no RID 500 account is among the users' {
            Use-Domain -User @(Get-UserFixture -Name 'alice' -Rid '1100')

            Test-MtAnssiAdBuiltInAdministratorRecentLogon | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'relative identifier 500'
            }
        }

        It 'is skipped when Maester returns no state' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { $null }

            Test-MtAnssiAdBuiltInAdministratorRecentLogon | Should -BeNullOrEmpty
        }
    }

    Context 'data requested' {
        It 'asks Maester for the domain and the users' {
            Use-Domain -User @(Get-UserFixture)

            Test-MtAnssiAdBuiltInAdministratorRecentLogon

            Should -Invoke Get-MtADDomainState -ModuleName Maester -ParameterFilter {
                ($Categories -join ',') -eq 'Domain,Users'
            }
        }
    }
}
