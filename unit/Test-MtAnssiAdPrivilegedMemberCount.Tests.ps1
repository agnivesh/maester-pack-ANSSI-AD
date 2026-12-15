BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPrivilegedFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.032.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdPrivilegedMemberCount {
        InModuleScope Maester { Test-MtAnssiAdPrivilegedMemberCount }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }

    # Count privileged users admin1..adminN in Domain Admins, plus the built-in Administrator
    # and a domain controller, in a forest of the given number of domains.
    function Use-Count {
        param([int] $Count, [AllowNull()] [object] $Domains = 1, [hashtable] $ExtraMember = @{},
            [switch] $Child, [switch] $DuplicateSam)
        $users = @(Get-FixtureObject -Name 'Administrator' -Rid '500') +
        @(foreach ($n in 1..$Count) {
                $extra = if ($DuplicateSam -and $n -eq $Count) {
                    @{ SamAccountName = 'admin1' }
                } else { @{} }
                Get-FixtureObject -Name "admin$n" -Rid ([string](1100 + $n)) -Extra $extra
            })
        $members = @('Administrator') + @(foreach ($n in 1..$Count) { "admin$n" })
        $member = @{ 'Domain Admins' = $members }
        foreach ($key in $ExtraMember.Keys) { $member[$key] = $ExtraMember[$key] }
        $dc = Get-FixtureObject -Name 'DC1' -Rid '1000' -Extra @{
            PrimaryGroupId = 516; UserAccountControl = 532480 }
        $forest = if ($null -eq $Domains) { $null } else {
            [PSCustomObject]@{ Domains = [string[]]@(1..$Domains | ForEach-Object { "d$_.com" }) }
        }
        $entry = [PSCustomObject]@{ ServerReference = 'CN=x'; IsReadOnly = $false }
        $set = @{
            User = $users; Computer = @($dc); Member = $member
            Group = @(Get-FixtureGroup -Also 'Domain Controllers')
            Extra = @{ Forest = $forest; DomainControllers = @($entry) }
        }
        if ($Child) { Use-ChildAd -Privileged $set } else { Use-PrivilegedAd @set }
    }
}

Describe 'Test-MtAnssiAdPrivilegedMemberCount' {
    BeforeEach { Initialize-PrivilegedTest }

    Context 'verdict' {
        It 'passes with 50 privileged accounts, the built-in Administrator and DCs not counted' {
            Use-Count -Count 50

            Test-MtAnssiAdPrivilegedMemberCount | Should -Be $true
        }

        It 'is <Want> with <Count> accounts in a child domain, and says who is missing' -ForEach @(
            @{ Count = 50; Want = $true }, @{ Count = 51; Want = $false }
        ) {
            Use-Count -Count $Count -Child

            Test-MtAnssiAdPrivilegedMemberCount | Should -Be $Want

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'count leaves out the Enterprise Admins of the forest root' -and
                $Result -match 'run the pack against the root domain too'
            }
        }

        It 'does not mention the forest root in the root domain' {
            Use-Count -Count 50

            $null = Test-MtAnssiAdPrivilegedMemberCount

            Should -Invoke @detail -ParameterFilter { $Result -notmatch 'forest root' }
        }

        It 'fails with 51 privileged accounts' {
            Use-Count -Count 51

            Test-MtAnssiAdPrivilegedMemberCount | Should -Be $false
        }

        It 'allows 3 per domain when that is more than 50: <Count> in 20 domains' -ForEach @(
            @{ Count = 60; Expected = $true }
            @{ Count = 61; Expected = $false }
        ) {
            Use-Count -Count $Count -Domains 20

            Test-MtAnssiAdPrivilegedMemberCount | Should -Be $Expected
        }

        It 'counts an account reached through several groups once' {
            $groups = @{ Administrators = @(foreach ($n in 1..50) { "admin$n" }) }
            Use-Count -Count 50 -ExtraMember $groups

            Test-MtAnssiAdPrivilegedMemberCount | Should -Be $true
        }
    }

    Context 'severity' {
        It 'passes with Critical severity (most severe ANSSI grade 1/2)' {
            Use-Count -Count 50

            Test-MtAnssiAdPrivilegedMemberCount | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter { $Severity -eq 'Critical' }
        }

        It 'fails at level 1 (Critical) when sAMAccountName-deduplicated count exceeds limit' {
            Use-Count -Count 51

            Test-MtAnssiAdPrivilegedMemberCount | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Severity -eq 'Critical' -and
                $Result -match 'ANSSI level 1 \(Critical\):'
            }
        }

        It 'fails at level 2 (High) when only distinct account count exceeds limit' {
            Use-Count -Count 51 -DuplicateSam

            Test-MtAnssiAdPrivilegedMemberCount | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Severity -eq 'High' -and
                $Result -match 'ANSSI level 2 \(High\):'
            }
        }
    }

    Context 'result text' {
        It 'gives the count and the limit' {
            Use-Count -Count 3

            Test-MtAnssiAdPrivilegedMemberCount

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'The domain has 3 privileged accounts' -and
                $Result -match 'The limit is 50' -and
                $Result -match 'read by the pack as CONTOSO\\\\scanner'
            }
        }

        It 'lists the accounts when there are too many' {
            Use-Count -Count 51

            Test-MtAnssiAdPrivilegedMemberCount

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'The domain has 51 privileged accounts' -and
                $Result -match '\| admin1 \| User \| True \| Domain Admins \|' -and
                $Result -notmatch '\| Administrator \|'
            }
        }
    }

    Context 'data that could not be read' {
        It 'is skipped when the forest was not returned' {
            Use-Count -Count 3 -Domains $null

            Test-MtAnssiAdPrivilegedMemberCount | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter { $SkippedCustomReason -match 'Forest' }
        }

        It 'is skipped when the list is incomplete and the count is under the limit' {
            $other = @{ Administrators = @('CN=EA,CN=Users,DC=root,DC=com') }
            Use-Count -Count 3 -ExtraMember $other

            Test-MtAnssiAdPrivilegedMemberCount | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'has 3 privileged accounts. The limit is 50' -and
                $SkippedCustomReason -match 'may be too low'
            }
        }

        It 'fails when the list is incomplete and the count is already over the limit' {
            $other = @{ Administrators = @('CN=EA,CN=Users,DC=root,DC=com') }
            Use-Count -Count 51 -ExtraMember $other

            Test-MtAnssiAdPrivilegedMemberCount | Should -Be $false
        }
    }
}
