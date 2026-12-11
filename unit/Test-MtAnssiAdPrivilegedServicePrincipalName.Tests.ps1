BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPrivilegedFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.034.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdPrivilegedServicePrincipalName {
        InModuleScope Maester { Test-MtAnssiAdPrivilegedServicePrincipalName }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }

    function Get-User {
        param([string] $Name = 'alice', [string[]] $Spn = @(), [bool] $Enabled = $true)
        Get-FixtureObject -Name $Name -Rid '1100' -Extra @{
            ServicePrincipalName = [string[]]$Spn; Enabled = $Enabled }
    }
}

Describe 'Test-MtAnssiAdPrivilegedServicePrincipalName' {
    BeforeEach { Initialize-PrivilegedTest }

    Context 'verdict' {
        It 'passes when no privileged user account has a service principal name' {
            Use-PrivilegedAd -User @(Get-User)

            Test-MtAnssiAdPrivilegedServicePrincipalName | Should -Be $true
        }

        It 'fails for a privileged user account with a service principal name' {
            Use-PrivilegedAd -User @(Get-User -Spn 'MSSQLSvc/sql1.contoso.com:1433')

            Test-MtAnssiAdPrivilegedServicePrincipalName | Should -Be $false
        }

        It 'fails for a disabled privileged user account too' {
            Use-PrivilegedAd -User @(Get-User -Spn 'http/web1' -Enabled $false)

            Test-MtAnssiAdPrivilegedServicePrincipalName | Should -Be $false
        }

        It 'passes for a privileged computer account, which has service principal names' {
            $computer = Get-FixtureObject -Name 'DC1' -Rid '1000' -Extra @{
                PrimaryGroupId = 516; UserAccountControl = 532480
                ServicePrincipalName = [string[]]@('ldap/dc1.contoso.com') }
            $groups = Get-FixtureGroup -Also 'Domain Controllers'
            Use-PrivilegedAd -User @(Get-User) -Computer @($computer) -Group $groups

            Test-MtAnssiAdPrivilegedServicePrincipalName | Should -Be $true
        }

        It 'passes for a user account with a service principal name that is not privileged' {
            Use-PrivilegedAd -User @((Get-User), (Get-User -Name 'svc' -Spn 'http/web1'))

            Test-MtAnssiAdPrivilegedServicePrincipalName | Should -Be $true
        }
    }

    Context 'result text' {
        It 'counts the privileged user accounts and names the identity when it passes' {
            Use-PrivilegedAd -User @(Get-User)

            Test-MtAnssiAdPrivilegedServicePrincipalName

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'None of the 1 privileged user accounts has a service' -and
                $Result -match 'read by the pack as CONTOSO\\\\scanner'
            }
        }

        It 'lists the accounts with their service principal names, escaped' {
            Use-PrivilegedAd -User @(Get-User -Spn 'http/web_1', 'cifs/x')

            Test-MtAnssiAdPrivilegedServicePrincipalName

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 of 1 privileged user accounts have a service principal name' -and
                $Result -match '\| http/web\\_1, cifs/x \|'
            }
        }
    }

    Context 'data that could not be read' {
        It 'is skipped when the list of privileged accounts is incomplete' {
            Use-PrivilegedAd -User @(Get-User) -Member @{
                'Domain Admins' = @('alice'); Administrators = @('CN=EA,CN=Users,DC=root,DC=com')
            }

            Test-MtAnssiAdPrivilegedServicePrincipalName | Should -BeNullOrEmpty
        }

        It 'is skipped with the reason when the privileged accounts cannot be listed' {
            Use-PrivilegedAd -Group @(Get-FixtureObject -Name 'Administrators' -Rid 'S-1-5-32-544')

            Test-MtAnssiAdPrivilegedServicePrincipalName | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'cannot be listed'
            }
        }
    }
}
