BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPrivilegedFixture.ps1"

    function Get-Privileged {
        InModuleScope Maester -Parameters @{ State = $script:fixtureState } {
            param($State)
            Get-MtAnssiAdPrivilegedAccount -State $State
        }
    }

    function Get-Name {
        param([object] $Privileged)
        @($Privileged.Account | ForEach-Object { $_.Item.Name })
    }

    function Format-Note {
        param([object] $Privileged)
        InModuleScope Maester -Parameters @{ Privileged = $Privileged } {
            param($Privileged)
            Format-MtAnssiAdUnresolvedNote -Privileged $Privileged
        }
    }

    function Get-Nested {
        param([string[]] $Name)
        $rid = 1500
        foreach ($item in $Name) { Get-FixtureObject -Name $item -Rid ([string]($rid++)) }
    }

    $script:users = @(
        Get-FixtureObject -Name 'alice' -Rid '1100'
        Get-FixtureObject -Name 'bob' -Rid '1101'
    )
}

Describe 'Expand-MtAnssiAdGroupMember' {
    BeforeEach { Initialize-PrivilegedTest }

    Context 'members found only by memberOf' {
        It 'adds a member that Domain Admins does not list, and is then not complete' {
            Use-PrivilegedAd -User $script:users -MemberOf @{
                alice = @('Domain Admins'); bob = @('Domain Admins') }

            $privileged = Get-Privileged

            Get-Name $privileged | Should -Be @('alice', 'bob')
            $privileged.Complete | Should -BeFalse
            Format-Note $privileged | Should -Match ('1 members of the privileged groups were ' +
                'found only by their memberOf attribute \(Domain Admins\)')
            Format-Note $privileged | Should -Match 'Accounts missing from the list were not'
            Format-Note $privileged | Should -Not -Match 'behind them'
        }

        It 'stays complete when memberOf finds only listed members, in any case' {
            Use-PrivilegedAd -MemberOf @{
                'CN=ALICE,CN=Users,DC=contoso,DC=com' = @('Domain Admins') }

            $privileged = Get-Privileged

            Get-Name $privileged | Should -Be @('alice')
            $privileged.Complete | Should -BeTrue
        }

        It 'adds a member that a nested group does not list' {
            Use-PrivilegedAd -User $script:users `
                -Group (@(Get-FixtureGroup) + @(Get-Nested 'Tier0')) `
                -Member @{ 'Domain Admins' = @('alice', 'Tier0'); Tier0 = $null } `
                -MemberOf @{ bob = @('Tier0') }

            $privileged = Get-Privileged

            Get-Name $privileged | Should -Contain 'bob'
            $privileged.Complete | Should -BeFalse
            $privileged.ReadNote | Should -Not -Match 'taken as empty'
        }

        It 'walks a nested group that only memberOf shows, and a loop once' {
            Use-PrivilegedAd -User $script:users `
                -Group (@(Get-FixtureGroup) + @(Get-Nested 'Tier0', 'Tier1')) `
                -Member @{
                'Domain Admins' = @('alice'); Tier0 = @('Tier1'); Tier1 = @('Tier0', 'bob') } `
                -MemberOf @{ Tier0 = @('Domain Admins') }

            Get-Name (Get-Privileged) | Should -Contain 'bob'
        }

        It 'does not report a group outside the walk' {
            Use-PrivilegedAd -User $script:users `
                -Group (@(Get-FixtureGroup) + @(Get-Nested 'Sales')) `
                -MemberOf @{ bob = @('Sales') }

            (Get-Privileged).Complete | Should -BeTrue
        }

        It 'asks for all groups of one nesting level in one search, once per run' {
            Use-PrivilegedAd -Group (@(Get-FixtureGroup) + @(Get-Nested 'Tier0', 'Tier1')) `
                -Member @{ 'Domain Admins' = @('alice', 'Tier0', 'Tier1') }

            $null = Get-Privileged
            $null = Get-Privileged

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 2 -Exactly `
                -ParameterFilter { $Filter -like '(|(memberOf=*' }
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $Filter -like '(|(memberOf=*' -and $Filter -match 'Tier0' -and
                $Filter -match 'Tier1' -and $Filter -notmatch 'Admins'
            }
        }

        It 'gives the reason when the memberOf search fails' {
            Use-PrivilegedAd
            Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
                $Filter -like '(|(memberOf=*'
            } -MockWith { throw 'Too busy.' }

            (Get-Privileged).Reason | Should -Match 'Too busy\.'
        }
    }

    Context 'groups without members after the union' {
        It 'names a nested group and states the limit, and stays complete' {
            Use-PrivilegedAd -Group (@(Get-FixtureGroup) + @(Get-Nested 'Tier_0')) `
                -Member @{ 'Domain Admins' = @('alice', 'Tier_0'); 'Tier_0' = $null }

            $privileged = Get-Privileged

            $privileged.Complete | Should -BeTrue
            $privileged.ReadNote | Should -Match ('1 nested groups returned no member and were ' +
                'taken as empty \(Tier\\_0\)')
            $privileged.ReadNote | Should -Match 'would go unnoticed'
        }

        It 'names ten nested groups and counts the others' {
            $names = @(11..22 | ForEach-Object { "g$_" })
            $member = @{ 'Domain Admins' = @('alice') + $names }
            foreach ($name in $names) { $member[$name] = $null }
            Use-PrivilegedAd -Group (@(Get-FixtureGroup) + @(Get-Nested $names)) -Member $member

            (Get-Privileged).ReadNote | Should -Match '12 nested groups .*g11, .*g20 and 2 more\)'
        }

        It 'names a nested group found only as primary group, and does not call it empty' {
            $users = Get-FixtureObject -Name 'Domain Users' -Rid '513'
            Use-PrivilegedAd -User $script:users -Group (@(Get-FixtureGroup) + $users) -Member @{
                'Domain Admins' = @('alice'); Administrators = @('Domain Users')
                'Domain Users' = $null }

            $privileged = Get-Privileged

            Get-Name $privileged | Should -Contain 'bob'
            $privileged.Complete | Should -BeTrue
            $privileged.ReadNote | Should -Match ('1 nested groups returned no member; only ' +
                'accounts that have them as primary group were found \(Domain Users\)')
            $privileged.ReadNote | Should -Not -Match 'taken as empty'
        }

        It 'names an empty nested group and one found only as primary group apart' {
            $nested = @(Get-FixtureObject -Name 'Domain Users' -Rid '513') + @(Get-Nested 'Tier0')
            Use-PrivilegedAd -Group (@(Get-FixtureGroup) + $nested) -Member @{
                'Domain Admins' = @('alice'); Administrators = @('Domain Users', 'Tier0')
                'Domain Users' = $null; Tier0 = $null }

            $note = (Get-Privileged).ReadNote

            $note | Should -Match '1 nested groups returned no member and .* empty \(Tier0\)'
            $note | Should -Match 'as primary group were found \(Domain Users\)'
        }

        It 'does not name an empty operator group' {
            Use-PrivilegedAd -Member @{ 'Domain Admins' = @('alice'); 'Account Operators' = $null }

            (Get-Privileged).ReadNote | Should -Not -Match 'taken as empty'
        }

        It 'is not complete when memberOf also finds no member of Administrators' {
            Use-PrivilegedAd -Member @{ 'Domain Admins' = @('alice'); Administrators = $null }

            (Get-Privileged).Complete | Should -BeFalse
        }
    }
}
