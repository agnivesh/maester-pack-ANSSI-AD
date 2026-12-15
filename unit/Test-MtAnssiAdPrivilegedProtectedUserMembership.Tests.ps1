BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPrivilegedFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.062.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdPrivilegedProtectedUserMembership {
        InModuleScope Maester { Test-MtAnssiAdPrivilegedProtectedUserMembership }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }

    $script:groups = @(Get-FixtureGroup -Also 'Protected Users') +
    @(Get-FixtureObject -Name 'Tier0' -Rid '1500')
}

Describe 'Test-MtAnssiAdPrivilegedProtectedUserMembership' {
    BeforeEach { Initialize-PrivilegedTest }

    Context 'verdict' {
        It 'passes when every privileged user is a member of Protected Users' {
            Use-PrivilegedAd -Group $groups -Member @{
                'Domain Admins' = @('alice'); 'Protected Users' = @('alice') }

            Test-MtAnssiAdPrivilegedProtectedUserMembership | Should -Be $true
        }

        It 'passes for a member through a nested group' {
            Use-PrivilegedAd -Group $groups -Member @{
                'Domain Admins' = @('alice'); 'Protected Users' = @('Tier0'); Tier0 = @('alice') }

            Test-MtAnssiAdPrivilegedProtectedUserMembership | Should -Be $true
        }

        It 'fails for a privileged user outside Protected Users' {
            Use-PrivilegedAd -Group $groups -Member @{ 'Domain Admins' = @('alice') }

            Test-MtAnssiAdPrivilegedProtectedUserMembership | Should -Be $false
        }

        It 'fails for a disabled privileged user outside Protected Users too' {
            $user = Get-FixtureObject -Name 'alice' -Rid '1100' -Extra @{ Enabled = $false }
            Use-PrivilegedAd -User @($user) -Group $groups -Member @{ 'Domain Admins' = @('alice') }

            Test-MtAnssiAdPrivilegedProtectedUserMembership | Should -Be $false
        }

        It 'fails for every privileged user when the domain has no Protected Users group' {
            Use-PrivilegedAd

            Test-MtAnssiAdPrivilegedProtectedUserMembership | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'No Protected Users group was found' -and
                $Result -notmatch 'domain has no Protected Users'
            }
        }

        It '<Verdict> for a member only through a <Label> group' -ForEach @(
            @{ Verdict = 'fails'; Label = 'distribution'; Scope = 'Global'; Expected = $false }
            @{ Verdict = 'is skipped'; Label = 'unread'; Scope = 'Unknown'; Expected = $null }
        ) {
            # Maester gives Distribution and Unknown when it could not read groupType.
            $mail = Get-FixtureObject -Name 'Mail' -Rid '1501' -Extra @{
                GroupCategory = 'Distribution'; GroupScope = $Scope }
            Use-PrivilegedAd -Group ($groups + $mail) -Member @{
                'Domain Admins' = @('alice'); 'Protected Users' = @('Mail'); Mail = @('alice') }

            Test-MtAnssiAdPrivilegedProtectedUserMembership | Should -Be $Expected
        }

        It 'finds an account privileged through a distribution group' {
            $mail = Get-FixtureObject -Name 'Mail' -Rid '1501' -Extra @{
                GroupCategory = 'Distribution' }
            Use-PrivilegedAd -Group ($groups + $mail) -Member @{
                'Domain Admins' = @('Mail'); Mail = @('alice') }

            Test-MtAnssiAdPrivilegedProtectedUserMembership | Should -Be $false
        }

        It 'does not evaluate privileged computer accounts' {
            $computer = Get-FixtureObject -Name 'DC1' -Rid '1000' -Extra @{
                PrimaryGroupId = 516; UserAccountControl = 532480 }
            Use-PrivilegedAd -Computer @($computer) -Group ($groups + @(
                    Get-FixtureObject -Name 'Domain Controllers' -Rid '516')) -Member @{
                'Domain Admins' = @('alice'); 'Protected Users' = @('alice') }

            Test-MtAnssiAdPrivilegedProtectedUserMembership | Should -Be $true
        }
    }

    Context 'result text' {
        It 'counts the privileged users and names the identity when it passes' {
            Use-PrivilegedAd -Group $groups -Member @{
                'Domain Admins' = @('alice'); 'Protected Users' = @('alice') }

            Test-MtAnssiAdPrivilegedProtectedUserMembership

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'All 1 privileged user accounts are members of Protected Users' -and
                $Result -match 'read by the pack as CONTOSO\\\\scanner'
            }
        }

        It 'lists the accounts outside the group' {
            Use-PrivilegedAd -Group $groups -Member @{ 'Domain Admins' = @('alice') }

            Test-MtAnssiAdPrivilegedProtectedUserMembership

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 of 1 privileged user accounts are not members of Protected' -and
                $Result -match '\| alice \| User \| True \|'
            }
        }
    }

    Context 'members of Protected Users found only by memberOf' {
        BeforeEach {
            $script:two = @(
                Get-FixtureObject -Name 'alice' -Rid '1100'
                Get-FixtureObject -Name 'bob' -Rid '1101'
            )
        }

        It 'passes when memberOf shows every privileged user in the group' {
            Use-PrivilegedAd -Group $groups -Member @{
                'Domain Admins' = @('alice'); 'Protected Users' = $null
            } -MemberOf @{ alice = @('Protected Users') }

            Test-MtAnssiAdPrivilegedProtectedUserMembership | Should -Be $true
        }

        It 'is skipped for a user outside when <Group> hides a member' -ForEach @(
            @{ Group = 'Protected Users' }, @{ Group = 'Tier0' }
        ) {
            Use-PrivilegedAd -User $script:two -Group $groups -Member @{
                'Domain Admins' = @('alice', 'bob'); 'Protected Users' = @('Tier0')
            } -MemberOf @{ alice = @($Group) }

            Test-MtAnssiAdPrivilegedProtectedUserMembership | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match '1 of 2 privileged user accounts could not be assessed'
            }
        }

        It '<Verdict> when a nested <Label> group hides a member' -ForEach @(
            @{ Verdict = 'fails'; Label = 'distribution'; Scope = 'Global'; Expected = $false }
            @{ Verdict = 'is skipped'; Label = 'unread'; Scope = 'Unknown'; Expected = $null }
        ) {
            $mail = Get-FixtureObject -Name 'Mail' -Rid '1501' -Extra @{
                GroupCategory = 'Distribution'; GroupScope = $Scope }
            Use-PrivilegedAd -User $script:two -Group ($groups + $mail) -Member @{
                'Domain Admins' = @('alice', 'bob'); 'Protected Users' = @('Mail')
            } -MemberOf @{ alice = @('Mail') }

            Test-MtAnssiAdPrivilegedProtectedUserMembership | Should -Be $Expected
        }

        It 'does not name an empty nested distribution group' {
            $mail = Get-FixtureObject -Name 'Mail' -Rid '1501' -Extra @{
                GroupCategory = 'Distribution' }
            Use-PrivilegedAd -Group ($groups + $mail) -Member @{
                'Domain Admins' = @('alice'); 'Protected Users' = @('Mail'); Mail = $null }

            Test-MtAnssiAdPrivilegedProtectedUserMembership | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter { $Result -notmatch 'taken as empty' }
        }

        It 'fails and names a nested group without members' {
            Use-PrivilegedAd -Group $groups -Member @{
                'Domain Admins' = @('alice'); 'Protected Users' = @('Tier0'); Tier0 = $null }

            Test-MtAnssiAdPrivilegedProtectedUserMembership | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 nested groups returned no member .* taken as empty \(Tier0\)'
            }
        }
    }

    Context 'data that could not be read' {
        It 'is skipped when Protected Users may be a group returned without its SID' {
            $noSid = Get-FixtureObject -Name 'Mystery' -Rid '1502' -Extra @{ Sid = $null }
            Use-PrivilegedAd -Group (@(Get-FixtureGroup) + $noSid)

            Test-MtAnssiAdPrivilegedProtectedUserMembership | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match '1 of 1 privileged user accounts could not be assessed'
            }
        }

        It 'fails with the doubt when Protected Users shows no member' {
            Use-PrivilegedAd -Group $groups -Member @{
                'Domain Admins' = @('alice'); 'Protected Users' = $null }

            Test-MtAnssiAdPrivilegedProtectedUserMembership | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'Protected Users returned no member: it is empty, or the identity'
            }
        }

        It 'is skipped when a member of Protected Users could not be followed' {
            Use-PrivilegedAd -Group $groups -Member @{
                'Domain Admins' = @('alice')
                'Protected Users' = @('CN=G,CN=Users,DC=other,DC=com')
            }

            Test-MtAnssiAdPrivilegedProtectedUserMembership | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match '1 of 1 privileged user accounts could not be assessed'
            }
        }

        It 'is skipped when the list of privileged accounts is incomplete' {
            Use-PrivilegedAd -Group $groups -Member @{
                'Domain Admins' = @('alice'); 'Protected Users' = @('alice')
                Administrators = @('CN=EA,CN=Users,DC=root,DC=com')
            }

            Test-MtAnssiAdPrivilegedProtectedUserMembership | Should -BeNullOrEmpty
        }

        It 'is skipped with the reason when the privileged accounts cannot be listed' {
            Use-PrivilegedAd -Group @(Get-FixtureObject -Name 'Administrators' -Rid 'S-1-5-32-544')

            Test-MtAnssiAdPrivilegedProtectedUserMembership | Should -BeNullOrEmpty
        }
    }

    Context 'domain functional level' {
        It 'warns on pass when DomainMode is below Windows Server 2012 R2' {
            Use-PrivilegedAd -Group $groups -Member @{
                'Domain Admins' = @('alice'); 'Protected Users' = @('alice') }
            Add-Member -InputObject $script:fixtureState.Domain -NotePropertyName 'DomainMode' `
                -NotePropertyValue 'Windows2012Domain'

            Test-MtAnssiAdPrivilegedProtectedUserMembership | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match ('domain functional level.*Windows2012Domain.*' +
                    'below Windows Server 2012 R2') -and
                $Result -match 'domain-controller-side enforcement' -and
                $Result -match 'Protected Users'
            }
        }

        It 'warns on fail when DomainMode is below Windows Server 2012 R2' {
            Use-PrivilegedAd -Group $groups -Member @{ 'Domain Admins' = @('alice') }
            Add-Member -InputObject $script:fixtureState.Domain -NotePropertyName 'DomainMode' `
                -NotePropertyValue 'Windows2012Domain'

            Test-MtAnssiAdPrivilegedProtectedUserMembership | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match ('domain functional level.*Windows2012Domain.*' +
                    'below Windows Server 2012 R2') -and
                $Result -match 'domain-controller-side enforcement' -and
                $Result -match 'Protected Users' -and
                $Result -notmatch 'which would enforce' -and
                $Result -match 'client-side'
            }
        }

        It 'does not warn when DomainMode is Windows2012R2Domain or higher' {
            Use-PrivilegedAd -Group $groups -Member @{
                'Domain Admins' = @('alice'); 'Protected Users' = @('alice') }
            Add-Member -InputObject $script:fixtureState.Domain -NotePropertyName 'DomainMode' `
                -NotePropertyValue 'Windows2012R2Domain'

            Test-MtAnssiAdPrivilegedProtectedUserMembership | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -notmatch 'below Windows Server 2012 R2'
            }
        }
    }
}
