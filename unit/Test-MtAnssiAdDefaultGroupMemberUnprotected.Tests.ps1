BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPrivilegedFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.079.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdDefaultGroupMemberUnprotected {
        InModuleScope Maester { Test-MtAnssiAdDefaultGroupMemberUnprotected }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }

    function Get-DefaultGroup {
        param([switch] $NoCreator, [switch] $NoHyperV, [switch] $KeyAdmin)
        $list = @(Get-FixtureGroup)
        $list += Get-FixtureObject -Name 'Replicator' -Rid 'S-1-5-32-552'
        $list += Get-FixtureObject -Name 'Read-only Domain Controllers' -Rid '521'
        if (-not $NoCreator) {
            $list += Get-FixtureObject -Name 'Group Policy Creator Owners' -Rid '520' }
        if (-not $NoHyperV) {
            $list += Get-FixtureObject -Name 'Hyper-V Administrators' -Rid 'S-1-5-32-578' }
        if ($KeyAdmin) { $list += Get-FixtureObject -Name 'Key Admins' -Rid '526' }
        $list
    }

    function Get-Account {
        param([string] $Name, [string] $Rid)
        Get-FixtureObject -Name $Name -Rid $Rid -Extra @{ UserAccountControl = 512 }
    }

    # Administrator is in Domain Admins and in Group Policy Creator Owners, as by default; the
    # given members are added to the groups named in Member.
    function Use-Default {
        param([hashtable] $Member = @{}, [object[]] $Group = @(Get-DefaultGroup),
            [object[]] $User = @(), [hashtable] $MemberOf = @{})
        $users = @((Get-Account -Name 'Administrator' -Rid '500'),
            (Get-Account -Name 'bob' -Rid '1101')) + $User
        $map = @{ 'Domain Admins' = @('Administrator')
            'Group Policy Creator Owners' = @('Administrator') }
        foreach ($key in $Member.Keys) { $map[$key] = $Member[$key] }
        Use-PrivilegedAd -User $users -Group $Group -Member $map -MemberOf $MemberOf
    }
}

Describe 'Test-MtAnssiAdDefaultGroupMemberUnprotected' {
    BeforeEach { Initialize-PrivilegedTest }

    Context 'verdict' {
        It 'passes when the members are in a protected group, as by default' {
            Use-Default

            Test-MtAnssiAdDefaultGroupMemberUnprotected | Should -Be $true
        }

        It 'fails for a member of Group Policy Creator Owners in no protected group' {
            Use-Default -Member @{ 'Group Policy Creator Owners' = @('Administrator', 'bob') }

            Test-MtAnssiAdDefaultGroupMemberUnprotected | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 account\(s\)' -and
                $Result -match '\| bob \| User \| True \| Group Policy Creator Owners \|'
            }
        }

        It 'fails for a member of Hyper-V Administrators in no protected group' {
            Use-Default -Member @{ 'Hyper-V Administrators' = @('bob') }

            Test-MtAnssiAdDefaultGroupMemberUnprotected | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'Hyper-V Administrators'
            }
        }

        It 'passes when the member is also in <Group>, which adminSDHolder protects' -ForEach @(
            @{ Group = 'Server Operators' }
            @{ Group = 'Account Operators' }
            @{ Group = 'Backup Operators' }
            @{ Group = 'Print Operators' }
            @{ Group = 'Domain Admins' }
        ) {
            Use-Default -Member @{ 'Group Policy Creator Owners' = @('Administrator', 'bob')
                $Group = @('Administrator', 'bob') }

            Test-MtAnssiAdDefaultGroupMemberUnprotected | Should -Be $true
        }

        It 'passes when the member is in Key Admins, which adminSDHolder protects' {
            Use-Default -Group (Get-DefaultGroup -KeyAdmin) -Member @{
                'Group Policy Creator Owners' = @('Administrator', 'bob')
                'Key Admins' = @('bob') }

            Test-MtAnssiAdDefaultGroupMemberUnprotected | Should -Be $true
        }

        It 'passes when the member reaches a protected group through a nested group' {
            $nested = Get-FixtureObject -Name 'Tier0' -Rid '1500'
            Use-Default -Group (@(Get-DefaultGroup) + $nested) -Member @{
                'Group Policy Creator Owners' = @('Administrator', 'bob')
                'Domain Admins' = @('Administrator', 'Tier0'); 'Tier0' = @('bob') }

            Test-MtAnssiAdDefaultGroupMemberUnprotected | Should -Be $true
        }

        It 'fails for a member that only a group outside the protected list reaches' {
            $other = Get-FixtureObject -Name 'Ops' -Rid '1500'
            Use-Default -Group (@(Get-DefaultGroup) + $other) -Member @{
                'Group Policy Creator Owners' = @('Administrator', 'bob'); 'Ops' = @('bob') }

            Test-MtAnssiAdDefaultGroupMemberUnprotected | Should -Be $false
        }
    }

    Context 'result text' {
        It 'counts the accounts and names the identity when it passes' {
            Use-Default

            Test-MtAnssiAdDefaultGroupMemberUnprotected

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'in a protected group' -and
                $Result -match 'read by the pack as CONTOSO\\\\scanner'
            }
        }

        It 'escapes the account name' {
            $user = Get-Account -Name 'al_ice' -Rid '1102'
            Use-Default -User @($user) -Member @{
                'Group Policy Creator Owners' = @('Administrator', 'al_ice') }

            Test-MtAnssiAdDefaultGroupMemberUnprotected

            Should -Invoke @script:detail -ParameterFilter { $Result -match '\| al\\_ice \|' }
        }

        It 'is skipped, with the reason, when Hyper-V Administrators is not among the groups' {
            Use-Default -Group (Get-DefaultGroup -NoHyperV)

            Test-MtAnssiAdDefaultGroupMemberUnprotected | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'Hyper-V Administrators was not among the groups' -and
                $SkippedCustomReason -match 'Windows Server 2012'
            }
        }

        It 'fails for a finding in Group Policy Creator Owners and names the missing group' {
            Use-Default -Group (Get-DefaultGroup -NoHyperV) -Member @{
                'Group Policy Creator Owners' = @('Administrator', 'bob') }

            Test-MtAnssiAdDefaultGroupMemberUnprotected | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'Hyper-V Administrators was not among the groups'
            }
        }
    }

    Context 'members that only memberOf shows' {
        BeforeAll {
            $script:hyperV = 'CN=Hyper-V Administrators,CN=Users,DC=contoso,DC=com'
        }

        It 'finds a member of Hyper-V Administrators whose member attribute is hidden' {
            Use-Default -Member @{ 'Hyper-V Administrators' = $null } -MemberOf @{
                bob = @('Hyper-V Administrators') }

            Test-MtAnssiAdDefaultGroupMemberUnprotected | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\| bob \|' -and $Result -match 'found only by their memberOf'
            }
        }

        It 'does not pass when a default group hides members, although none is found' {
            Use-Default -Member @{ 'Hyper-V Administrators' = $null } -MemberOf @{
                Administrator = @('Hyper-V Administrators') }

            Test-MtAnssiAdDefaultGroupMemberUnprotected | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'found only by their memberOf'
            }
        }

        It 'does not fail when Replicator hides members that may protect the account' {
            $replicator = Get-FixtureObject -Name 'Replicator' -Rid 'S-1-5-32-552'
            Use-Default -Group (@(Get-DefaultGroup) + $replicator) -User @(
                Get-Account -Name 'carol' -Rid '1104') -Member @{
                'Group Policy Creator Owners' = @('Administrator', 'bob'); 'Replicator' = $null
            } -MemberOf @{ carol = @('Replicator') }

            Test-MtAnssiAdDefaultGroupMemberUnprotected | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'bob' -and $SkippedCustomReason -match 'memberOf'
            }
        }

        It 'counts Group Policy Creator Owners as read when memberOf shows a member' {
            Use-Default -Member @{ 'Group Policy Creator Owners' = $null } -MemberOf @{
                Administrator = @('Group Policy Creator Owners') }

            Test-MtAnssiAdDefaultGroupMemberUnprotected | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -notmatch 'could not be judged' -and
                $SkippedCustomReason -match 'found only by their memberOf'
            }
        }

        It 'does not change the privileged accounts kept for the run' {
            Use-Default -Member @{ 'Hyper-V Administrators' = $null } -MemberOf @{
                bob = @('Hyper-V Administrators') }

            Test-MtAnssiAdDefaultGroupMemberUnprotected

            $kept = InModuleScope Maester -Parameters @{ State = $script:fixtureState } {
                param($State)
                (Get-MtAnssiAdPrivilegedAccount -State $State).MemberMap
            }
            @($kept[$script:hyperV]).Count | Should -Be 0
        }

        It 'is skipped with the identity when the search by memberOf fails' {
            Use-Default
            Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
                $Filter -like '(|(memberOf=*' -and $Filter -like '*Group Policy Creator Owners*'
            } -MockWith { throw 'denied' }

            Test-MtAnssiAdDefaultGroupMemberUnprotected | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'denied' -and
                $SkippedCustomReason -match 'CONTOSO\\\\scanner'
            }
        }
    }

    Context 'data that could not be read' {
        It 'is skipped when Group Policy Creator Owners is not among the groups' {
            Use-Default -Group (Get-DefaultGroup -NoCreator)

            Test-MtAnssiAdDefaultGroupMemberUnprotected | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'Group Policy Creator Owners'
            }
        }

        It 'is skipped when Group Policy Creator Owners came back without members' {
            Use-Default -Member @{ 'Group Policy Creator Owners' = $null }

            Test-MtAnssiAdDefaultGroupMemberUnprotected | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'could not be judged'
            }
        }

        It 'is skipped when a member of a default group cannot be followed' {
            $dn = 'CN=carol,CN=Users,DC=other,DC=com'
            Use-Default -Member @{ 'Group Policy Creator Owners' = @('Administrator', $dn) }

            Test-MtAnssiAdDefaultGroupMemberUnprotected | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'could not be judged' -and
                $SkippedCustomReason -match 'carol'
            }
        }

        It 'fails beside a member that cannot be followed, and counts it' {
            $dn = 'CN=carol,CN=Users,DC=other,DC=com'
            Use-Default -Member @{ 'Group Policy Creator Owners' = @('Administrator', 'bob', $dn) }

            Test-MtAnssiAdDefaultGroupMemberUnprotected | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 member\(s\) of the default groups could not be judged'
            }
        }

        It 'does not fail when the protected groups may be incomplete: it is skipped' {
            $given = Get-DefaultGroup | Where-Object Name -NE 'Account Operators'
            Use-Default -Group $given -Member @{
                'Group Policy Creator Owners' = @('Administrator', 'bob') }

            Test-MtAnssiAdDefaultGroupMemberUnprotected | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'may be incomplete' -and
                $SkippedCustomReason -match 'bob'
            }
        }

        It 'does not fail when <Missing> was not returned: it may protect the member' -ForEach @(
            @{ Missing = 'Replicator' }
            @{ Missing = 'Read-only Domain Controllers' }
        ) {
            $given = Get-DefaultGroup | Where-Object Name -NE $Missing
            Use-Default -Group $given -Member @{
                'Group Policy Creator Owners' = @('Administrator', 'bob') }

            Test-MtAnssiAdDefaultGroupMemberUnprotected | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'protected groups may not be read completely' -and
                $SkippedCustomReason -match 'bob'
            }
        }

        It 'passes without Replicator when every member is in another protected group' {
            Use-Default -Group (Get-DefaultGroup | Where-Object Name -NE 'Replicator')

            Test-MtAnssiAdDefaultGroupMemberUnprotected | Should -Be $true
        }

        It 'is skipped when the primary group of a user was not read' {
            $user = Get-Account -Name 'dave' -Rid '1103'
            Use-PrivilegedAd -User @((Get-Account -Name 'Administrator' -Rid '500'), $user) `
                -Group (Get-DefaultGroup) -PrimaryGroup @{ dave = $null } -Member @{
                'Domain Admins' = @('Administrator')
                'Group Policy Creator Owners' = @('Administrator') }

            Test-MtAnssiAdDefaultGroupMemberUnprotected | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'primary group that was not read'
            }
        }

        It 'does not fail on a primary group that was not read, which may protect the member' {
            $user = Get-Account -Name 'dave' -Rid '1103'
            Use-PrivilegedAd -User @((Get-Account -Name 'Administrator' -Rid '500'), $user) `
                -Group (Get-DefaultGroup) -PrimaryGroup @{ dave = $null } -Member @{
                'Domain Admins' = @('Administrator')
                'Group Policy Creator Owners' = @('Administrator', 'dave') }

            Test-MtAnssiAdDefaultGroupMemberUnprotected | Should -BeNullOrEmpty
        }

        It 'is skipped with the reason when the privileged accounts cannot be listed' {
            Use-PrivilegedAd -Group @(Get-FixtureObject -Name 'Administrators' -Rid 'S-1-5-32-544')

            Test-MtAnssiAdDefaultGroupMemberUnprotected | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'cannot be listed'
            }
        }

        It 'is skipped when Maester returns no state' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { $null }

            Test-MtAnssiAdDefaultGroupMemberUnprotected | Should -BeNullOrEmpty
        }
    }

    Context 'data requested' {
        It 'asks Maester for the domain, accounts, groups and configuration' {
            Use-Default

            Test-MtAnssiAdDefaultGroupMemberUnprotected

            Should -Invoke Get-MtADDomainState -ModuleName Maester -ParameterFilter {
                ($Categories -join ',') -eq 'Domain,Users,Computers,Groups,Configuration'
            }
        }
    }
}
