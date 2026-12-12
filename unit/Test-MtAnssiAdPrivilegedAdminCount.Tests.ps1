BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPrivilegedFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.051.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdPrivilegedAdminCount {
        InModuleScope Maester { Test-MtAnssiAdPrivilegedAdminCount }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }

    # The adminCount the pack reads, by account name; $null leaves the attribute out, and a
    # name missing from the table gives no row.
    function Use-AdminCount {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', 'Value',
            Justification = 'The mock uses it through GetNewClosure; the analyzer misses that.')]
        param([hashtable] $Value)
        $rows = foreach ($name in $Value.Keys) {
            $attribute = @{}
            if ($null -ne $Value[$name]) { $attribute['adminCount'] = @([string]$Value[$name]) }
            [PSCustomObject]@{ DistinguishedName = Get-FixtureDn $name; Attribute = $attribute }
        }
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter -like '(|(distinguishedName=*'
        } -MockWith ({ $rows }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdPrivilegedAdminCount' {
    BeforeEach { Initialize-PrivilegedTest }

    Context 'verdict' {
        It 'passes when every member of a protected group has adminCount 1' {
            Use-PrivilegedAd
            Use-AdminCount @{ alice = 1 }

            Test-MtAnssiAdPrivilegedAdminCount | Should -Be $true
        }

        It 'fails for an adminCount of <Value>' -ForEach @(@{ Value = 0 }, @{ Value = 2 }) {
            Use-PrivilegedAd
            Use-AdminCount @{ alice = $Value }

            Test-MtAnssiAdPrivilegedAdminCount | Should -Be $false
        }

        It 'fails for a disabled account too' {
            $user = Get-FixtureObject -Name 'alice' -Rid '1100' -Extra @{ Enabled = $false }
            Use-PrivilegedAd -User @($user)
            Use-AdminCount @{ alice = 0 }

            Test-MtAnssiAdPrivilegedAdminCount | Should -Be $false
        }

        It 'fails for a computer account that is a member of a protected group' {
            $computer = Get-FixtureObject -Name 'SRV1' -Rid '1300' -Extra @{ PrimaryGroupId = 515 }
            Use-PrivilegedAd -Computer @($computer) `
                -Member @{ 'Domain Admins' = @('alice', 'SRV1') }
            Use-AdminCount @{ alice = 1; SRV1 = 0 }

            Test-MtAnssiAdPrivilegedAdminCount | Should -Be $false
        }

        It 'fails for a member of Key Admins, which AdminSDHolder protects too' {
            $groups = @(Get-FixtureGroup) + @(Get-FixtureObject -Name 'Key Admins' -Rid '526')
            Use-PrivilegedAd -Group $groups -Member @{ 'Key Admins' = @('alice') }
            Use-AdminCount @{ alice = 0 }

            Test-MtAnssiAdPrivilegedAdminCount | Should -Be $false
        }

        It 'fails for an absent adminCount when the read returned one for another account' {
            Use-PrivilegedAd -User @((Get-FixtureObject -Name 'alice' -Rid '1100'),
                (Get-FixtureObject -Name 'bob' -Rid '1101')) `
                -Member @{ 'Domain Admins' = @('alice', 'bob') }
            Use-AdminCount @{ alice = 1; bob = $null }

            Test-MtAnssiAdPrivilegedAdminCount | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\| bob \| User \| True \| not set \|' -and
                $Result -notmatch '\| alice \|' -and
                $Result -match '1 of them were returned without adminCount' -and
                $Result -match 'SDProp.*60 minutes.*dSHeuristics' -and
                $Result -notmatch 'changed it'
            }
        }

        It 'does not evaluate an account that is privileged only through its primary group' {
            Use-PrivilegedAd -Member @{} -PrimaryGroup @{ alice = 512 }
            Use-AdminCount @{ alice = 0 }

            Test-MtAnssiAdPrivilegedAdminCount | Should -Be $true
        }
    }

    Context 'result text' {
        It 'counts the members and names the identity when it passes' {
            Use-PrivilegedAd
            Use-AdminCount @{ alice = 1 }

            Test-MtAnssiAdPrivilegedAdminCount

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'All 1 members of privileged groups have adminCount' -and
                $Result -match 'read by the pack as CONTOSO\\\\scanner'
            }
        }

        It 'lists the accounts with their adminCount' {
            Use-PrivilegedAd
            Use-AdminCount @{ alice = 0 }

            Test-MtAnssiAdPrivilegedAdminCount

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 of 1 members of privileged groups have an' -and
                $Result -match 'Someone may have changed it' -and $Result -notmatch 'SDProp' -and
                $Result -match '\| alice \| User \| True \| 0 \|'
            }
        }

        It 'reads adminCount for the accounts by distinguished name' {
            Use-PrivilegedAd
            Use-AdminCount @{ alice = 1 }

            Test-MtAnssiAdPrivilegedAdminCount

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $Filter -eq '(|(distinguishedName=CN=alice,CN=Users,DC=contoso,DC=com))' -and
                ($Attribute -join ',') -eq 'adminCount'
            }
        }
    }

    Context 'data that could not be read' {
        It 'is skipped when the read returns an account without adminCount' {
            Use-PrivilegedAd
            Use-AdminCount @{ alice = $null }

            Test-MtAnssiAdPrivilegedAdminCount | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'without adminCount' -and
                $SkippedCustomReason -match 'alice'
            }
        }

        It 'is skipped when the read does not return an account' {
            Use-PrivilegedAd
            Use-AdminCount @{}

            Test-MtAnssiAdPrivilegedAdminCount | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match '1 of 1 members of privileged groups could'
            }
        }

        It 'is skipped and names an account that only the read of others returned' {
            Use-PrivilegedAd -User @((Get-FixtureObject -Name 'alice' -Rid '1100'),
                (Get-FixtureObject -Name 'bob' -Rid '1101')) `
                -Member @{ 'Domain Admins' = @('alice', 'bob') }
            Use-AdminCount @{ alice = 1 }

            Test-MtAnssiAdPrivilegedAdminCount | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match '1 of 2 members.*\(bob\)'
            }
        }

        It 'names ten of the accounts and counts the others' {
            $names = @(1..12 | ForEach-Object { "adm$_" })
            Use-PrivilegedAd -Member @{ 'Domain Admins' = $names } -User @(
                $names | ForEach-Object { Get-FixtureObject -Name $_ -Rid "20$($_.Substring(3))" })
            Use-AdminCount @{}

            Test-MtAnssiAdPrivilegedAdminCount | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'adm1, adm10, .* and 2 more\)'
            }
        }

        It 'is skipped with the error when the read of adminCount fails' {
            Use-PrivilegedAd
            Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
                $Filter -like '(|(distinguishedName=*'
            } -MockWith { throw 'Denied.' }

            Test-MtAnssiAdPrivilegedAdminCount | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'Denied\.'
            }
        }

        It 'is skipped when the list of privileged accounts is incomplete' {
            Use-PrivilegedAd -Member @{
                'Domain Admins' = @('alice'); Administrators = @('CN=EA,CN=Users,DC=root,DC=com')
            }
            Use-AdminCount @{ alice = 1 }

            Test-MtAnssiAdPrivilegedAdminCount | Should -BeNullOrEmpty
        }
    }
}
