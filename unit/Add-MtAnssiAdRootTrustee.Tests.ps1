BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPermissionFixture.ps1"

    $script:bob = "$script:domainSid-1102"

    # The context of a child domain with the account bob, after the question about the SIDs.
    function Get-Asked {
        param([hashtable] $MemberOf = @{}, [object] $PrimaryGroup = 513,
            [string[]] $Sid = $script:bob, [switch] $InRoot)
        if (-not $InRoot) { Use-ChildState }
        Use-PermissionAd -Privileged @{
            User         = @((Get-FixtureObject -Name 'alice' -Rid '1100'),
                (Get-FixtureObject -Name 'bob' -Rid '1102'))
            Group        = @(Get-FixtureGroup) + @(Get-FixtureObject -Name 'Staff' -Rid '1600') +
            @(Get-FixtureObject -Name 'Domain Users' -Rid '513')
            MemberOf     = $MemberOf
            PrimaryGroup = @{ bob = $PrimaryGroup }
        }
        InModuleScope Maester -Parameters @{ State = $script:fixtureState; Sid = $Sid } {
            param($State, $Sid)
            $context = Get-MtAnssiAdPermissionContext -State $State
            Add-MtAnssiAdRootTrustee -Context $context -Sid $Sid
            Add-MtAnssiAdRootTrustee -Context $context -Sid $Sid
            $context
        }
    }
}

Describe 'Add-MtAnssiAdRootTrustee' {
    BeforeEach { Initialize-PrivilegedTest }

    It 'trusts an account whose memberOf names RID <Rid> of the forest root' -ForEach @(
        @{ Rid = 518 }, @{ Rid = 519 }, @{ Rid = 527 }
    ) {
        $script:outsideSid = @{ $script:enterpriseAdmins = "$script:forestSid-$Rid" }

        $context = Get-Asked -MemberOf @{ bob = @($script:enterpriseAdmins) }

        $context.TrustedSid.Contains($script:bob) | Should -BeTrue
    }

    It 'trusts it through <Name>' -ForEach @(
        @{ Name = 'a nested group'; Set = @{ MemberOf = @{ bob = @('Staff')
                    Staff = @('CN=Enterprise Admins,CN=Users,DC=root,DC=com') } } }
        @{ Name = 'its primary group'; Set = @{ PrimaryGroup = 1600; MemberOf = @{
                    Staff = @('CN=Enterprise Admins,CN=Users,DC=root,DC=com') } } }
    ) {
        (Get-Asked @Set).TrustedSid.Contains($script:bob) | Should -BeTrue
    }

    It 'does not trust an account <Name>' -ForEach @(
        @{ Name = 'that shows no group'; MemberOf = @{} }
        @{ Name = 'in a loop of other groups'; MemberOf = @{
                bob = @('Staff'); Staff = @('Staff') } }
        @{ Name = 'that is in it only through Domain Users'; MemberOf = @{
                bob = @('Domain Users'); 'Domain Users' = @(
                    'CN=Enterprise Admins,CN=Users,DC=root,DC=com') } }
    ) {
        $context = Get-Asked -MemberOf $MemberOf

        $context.TrustedSid.Contains($script:bob) | Should -BeFalse
        $context.DoubtBySid.Count | Should -Be 0
    }

    It 'does not trust a member of a group with the name but another SID' {
        $script:outsideSid = @{ $script:enterpriseAdmins = 'S-1-5-21-9-9-9-519' }

        $context = Get-Asked -MemberOf @{ bob = @($script:enterpriseAdmins) }

        $context.TrustedSid.Contains($script:bob) | Should -BeFalse
    }

    It 'asks once for an account, and never for <Name>' -ForEach @(
        @{ Name = 'a SID that was not collected'; Sid = 'S-1-5-21-1-2-3-1999' }
        @{ Name = 'a group of everybody'; Sid = 'S-1-5-21-1-2-3-513' }
    ) {
        $null = Get-Asked -Sid $script:bob, $Sid

        Should -Invoke Search-MtAnssiAdDnReference -ModuleName Maester -Times 1 -Exactly `
            -ParameterFilter { $Attribute -eq 'memberOf' }
    }

    It 'does not search in the forest root domain' {
        $null = Get-Asked -InRoot

        Should -Invoke Search-MtAnssiAdDnReference -ModuleName Maester -Times 0 -Exactly
    }

    It 'doubts the account, with the error, when its groups cannot be read' {
        Mock Test-MtAnssiAdRootAdminMember -ModuleName Maester -MockWith { throw 'Down.' }

        $context = Get-Asked

        $context.TrustedSid.Contains($script:bob) | Should -BeFalse
        $context.DoubtBySid[$script:bob] | Should -Match 'could not be read \(Down\.\)'
    }
}
