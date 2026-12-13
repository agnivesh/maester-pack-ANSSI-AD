BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPermissionFixture.ps1"

    $script:bob = "$script:domainSid-1102"
    $script:carol = "$script:domainSid-1103"

    # The context of a child domain with the account bob, after the question about the SIDs.
    function Get-Asked {
        param([hashtable] $MemberOf = @{}, [object] $PrimaryGroup = 513,
            [string[]] $Sid = $script:bob, [string[]] $Later = $Sid, [object[]] $Group = @(),
            [hashtable] $Staff = @{}, [switch] $InRoot)
        if (-not $InRoot) { Use-ChildState }
        Use-PermissionAd -Privileged @{
            User         = @((Get-FixtureObject -Name 'alice' -Rid '1100'),
                (Get-FixtureObject -Name 'bob' -Rid '1102'),
                (Get-FixtureObject -Name 'carol' -Rid '1103'))
            Group        = @(Get-FixtureGroup) + $Group +
            @(Get-FixtureObject -Name 'Staff' -Rid '1600' -Extra $Staff) +
            @(Get-FixtureObject -Name 'Other' -Rid '1601') +
            @(Get-FixtureObject -Name 'Domain Users' -Rid '513')
            MemberOf     = $MemberOf
            PrimaryGroup = @{ bob = $PrimaryGroup }
        }
        $ask = @{ State = $script:fixtureState; Sid = $Sid; Later = $Later }
        InModuleScope Maester -Parameters $ask {
            param($State, $Sid, $Later)
            $context = Get-MtAnssiAdPermissionContext -State $State
            Add-MtAnssiAdRootTrustee -Context $context -Sid $Sid
            Add-MtAnssiAdRootTrustee -Context $context -Sid $Later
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

    It 'does not trust a path through a group that is <Name>' -ForEach @(
        @{ Name = 'a distribution group'; Staff = @{ GroupCategory = 'Distribution' } }
        @{ Name = 'of an unknown type'
            Staff = @{ GroupCategory = 'Distribution'; GroupScope = 'Unknown' } }
    ) {
        $set = @{ Staff = $Staff; Sid = @($script:bob, "$script:domainSid-1600") }
        $path = @{ bob = @('Staff'); Staff = @($script:enterpriseAdmins) }

        $context = Get-Asked @set -MemberOf $path
        $context.TrustedSid.Contains($script:bob) | Should -BeFalse
        $context.TrustedSid.Contains("$script:domainSid-1600") | Should -BeFalse

        Initialize-PrivilegedTest
        $context = Get-Asked @set -PrimaryGroup 1600 -MemberOf @{ Staff = $path.Staff }
        $context.TrustedSid.Contains($script:bob) | Should -BeFalse

        Initialize-PrivilegedTest
        $context = Get-Asked @set -MemberOf @{ bob = $path.Staff }
        $context.TrustedSid.Contains($script:bob) | Should -BeTrue
    }

    It 'does not follow a group of the root, which a search here cannot find' {
        $nested = 'CN=Nested,CN=Users,DC=root,DC=com'

        $context = Get-Asked -MemberOf @{
            bob = @($nested); $nested = @($script:enterpriseAdmins) }

        $context.TrustedSid.Contains($script:bob) | Should -BeFalse
        Should -Invoke Search-MtAnssiAdDnReference -ModuleName Maester -Times 1 -Exactly `
            -ParameterFilter { $Attribute -eq 'memberOf' }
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

    It 'asks for all accounts at once, and for a common group once' {
        $null = Get-Asked -Sid $script:bob, $script:carol -MemberOf @{
            bob = @('Staff'); carol = @('Staff'); Staff = @('Other') }

        Should -Invoke Search-MtAnssiAdDnReference -ModuleName Maester -Times 1 -Exactly `
            -ParameterFilter { $Filter -match 'CN=bob,.*CN=carol,' }
        Should -Invoke Search-MtAnssiAdDnReference -ModuleName Maester -Times 1 -Exactly `
            -ParameterFilter { $Filter -match 'CN=Staff,' }
    }

    It 'follows a chain of <Count> groups: trusted is <Want>' -ForEach @(
        @{ Count = 20; Want = $true }, @{ Count = 21; Want = $false }
    ) {
        $chain = @{ bob = @('G1'); "G$Count" = @($script:enterpriseAdmins) }
        foreach ($n in 1..($Count - 1)) { $chain["G$n"] = @("G$($n + 1)") }
        $group = foreach ($n in 1..$Count) {
            Get-FixtureObject -Name "G$n" -Rid ([string](3000 + $n)) }

        $context = Get-Asked -MemberOf $chain -Group $group

        $context.TrustedSid.Contains($script:bob) | Should -Be $Want
        $context.RootLookupNote | Should -BeNullOrEmpty
    }

    It 'keeps the finding, says why once and asks no more when a search fails' {
        Mock Search-MtAnssiAdDnReference -ModuleName Maester -ParameterFilter {
            $Attribute -eq 'memberOf' } -MockWith { throw 'Down.' }

        $context = Get-Asked -Sid $script:bob -Later $script:carol

        $context.TrustedSid.Contains($script:bob) | Should -BeFalse
        $context.DoubtBySid.Count | Should -Be 0
        $context.RootLookupNote | Should -Match 'could not be read \(Down\\?\.\).*forest root'
        Should -Invoke Search-MtAnssiAdDnReference -ModuleName Maester -Times 1 -Exactly `
            -ParameterFilter { $Attribute -eq 'memberOf' }
    }
}
