BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPrivilegedFixture.ps1"

    function Get-Privileged {
        InModuleScope Maester -Parameters @{ State = $script:fixtureState } {
            param($State)
            $found = Get-MtAnssiAdPrivilegedAccount -State $State
            $found | Add-Member -NotePropertyName Note -NotePropertyValue (
                Format-MtAnssiAdUnresolvedNote -Privileged $found) -PassThru
        }
    }
}

Describe 'The list of privileged accounts with objects that hide their class' {
    BeforeEach { Initialize-PrivilegedTest }

    It 'is incomplete when a group that hides its class is <Name>' -ForEach @(
        @{ Name = 'a member of a privileged group'
            Set = @{ Member = @{ 'Domain Admins' = @('alice', 'Hidden') } } }
        @{ Name = 'a member that only its memberOf shows'
            Set = @{ MemberOf = @{ Hidden = @('Domain Admins') } } }
        @{ Name = 'in a group nested in a privileged one'; Nested = $true
            Set = @{ Member = @{ 'Domain Admins' = @('alice', 'Nested'); Nested = @('Hidden') } } }
    ) {
        $group = @(Get-FixtureGroup)
        if ($Nested) { $group += Get-FixtureObject -Name 'Nested' -Rid '1600' }
        Use-PrivilegedAd @Set -Group $group

        $privileged = Get-Privileged

        $privileged.Complete | Should -BeFalse
        $privileged.Unresolved.DistinguishedName | Should -Be @(Get-FixtureDn 'Hidden')
        $privileged.Note | Should -Match 'an object that hides its class'
    }

    It 'stays complete for a hidden group that is in no privileged group' {
        Use-PrivilegedAd -MemberOf @{ alice = @('Hidden'); Hidden = @('Other') }

        (Get-Privileged).Complete | Should -BeTrue
    }

    It 'is incomplete for an account with primary group <Rid> that hides its class' -ForEach @(
        @{ Rid = 512; Group = 'Domain Admins' }, @{ Rid = 1600; Group = 'Nested' }
    ) {
        $script:unseen = @(@{ Name = 'ghost'; PrimaryGroup = $Rid })
        Use-PrivilegedAd -Member @{ 'Domain Admins' = @('alice', 'Nested') } `
            -Group @(@(Get-FixtureGroup) + (Get-FixtureObject -Name 'Nested' -Rid '1600'))

        $privileged = Get-Privileged

        $privileged.Complete | Should -BeFalse
        $privileged.Unresolved.DistinguishedName | Should -Be @(Get-FixtureDn 'ghost')
        $privileged.Unresolved.Group | Should -Be @($Group)
    }

    It 'stays complete for a hidden account with an ordinary primary group' {
        $script:unseen = @(@{ Name = 'ghost'; PrimaryGroup = 1700 })
        Use-PrivilegedAd

        (Get-Privileged).Complete | Should -BeTrue
    }

    It 'stays complete when the search by primary group finds accounts that were collected' {
        $script:unseen = @(@{ Name = 'alice'; PrimaryGroup = 512 })
        Use-PrivilegedAd

        $privileged = Get-Privileged

        $privileged.Complete | Should -BeTrue
        @($privileged.Account).Count | Should -Be 1
    }

    It 'is incomplete when only a search by SID finds group <Rid>' -ForEach @(
        @{ Rid = 526 }, @{ Rid = 527 }
    ) {
        $script:unseen = @(@{ Name = 'Keys'; Sid = "$script:domainSid-$Rid" })
        Use-PrivilegedAd

        $privileged = Get-Privileged

        $privileged.Complete | Should -BeFalse
        $privileged.Note | Should -Match "were not returned \(S-1-5-21-1-2-3-$Rid\)"
    }

    It 'does not search Key Admins by SID when Maester returned both groups' {
        Use-PrivilegedAd -Group @(@(Get-FixtureGroup) +
            (Get-FixtureObject -Name 'Key Admins' -Rid '526') +
            (Get-FixtureObject -Name 'Enterprise Key Admins' -Rid '527'))

        (Get-Privileged).Complete | Should -BeTrue
        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly `
            -ParameterFilter { $Filter -like '*objectSid=*' }
    }

    It 'gives the reason to skip when a search without a class fails' {
        Use-PrivilegedAd
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter -like '(|(primaryGroupID=*' } -MockWith { throw 'Down.' }

        (Get-Privileged).Reason | Should -Match 'Down\\?\.'
    }
}
