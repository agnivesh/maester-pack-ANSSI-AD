BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPermissionFixture.ps1"

    function Get-Context {
        InModuleScope Maester -Parameters @{ State = $script:fixtureState } {
            param($State)
            Get-MtAnssiAdPermissionContext -State $State
        }
    }

    function Use-ChildDomain {
        param([object[]] $Trust)
        Use-PermissionAd -State @{ Trusts = $Trust }
        $script:fixtureState.Domain.DnsRoot = 'contoso.com'
        $script:fixtureState.Domain.Forest = 'root.com'
    }
}

Describe 'Get-MtAnssiAdPermissionContext' {
    BeforeEach { Initialize-PrivilegedTest }

    It 'trusts the privileged accounts and groups, nested groups included' {
        $group = @(Get-FixtureGroup) + @(Get-FixtureObject -Name 'Tier0' -Rid '1600')
        Use-PermissionAd -Privileged @{
            Group = $group; Member = @{ 'Domain Admins' = @('Tier0'); 'Tier0' = @('alice') }
        }

        $context = Get-Context

        $context.Reason | Should -BeNullOrEmpty
        foreach ($sid in "$script:domainSid-1100", "$script:domainSid-1600",
            "$script:domainSid-512", 'S-1-5-32-548') {
            $context.TrustedSid.Contains($sid) | Should -Be $true -Because $sid
        }
        $context.TrustedSid.Contains("$script:domainSid-1200") | Should -Be $false
        $context.ListGap | Should -BeNullOrEmpty
    }

    It 'does not trust <Name> nested in a privileged group, nor its members' -ForEach @(
        @{ Name = 'Domain Users'; Member = 'Domain Users'; Note = 'Domain Users is nested' }
        @{ Name = 'Authenticated Users'; Note = 'Authenticated Users is nested'
            Member = 'CN=S-1-5-11,CN=ForeignSecurityPrincipals,DC=contoso,DC=com' }
    ) {
        Use-PermissionAd -Privileged @{
            Group  = @(Get-FixtureGroup) + @((Get-FixtureObject -Name 'Domain Users' -Rid '513'),
                (Get-FixtureObject -Name 'Ops' -Rid '1601'))
            User   = @((Get-FixtureObject -Name 'alice' -Rid '1100'),
                (Get-FixtureObject -Name 'bob' -Rid '1102'))
            Member = @{
                'Domain Admins' = @('alice'); 'Print Operators' = @('Ops'); Ops = @($Member) }
        }

        $context = Get-Context

        foreach ($rid in 513, 1102) {
            $context.TrustedSid.Contains("$script:domainSid-$rid") | Should -Be $false
        }
        $context.TrustedSid.Contains('S-1-5-11') | Should -Be $false
        $context.TrustedSid.Contains("$script:domainSid-1100") | Should -Be $true
        $context.TrustedSid.Contains("$script:domainSid-1601") | Should -Be $true
        # The map is kept for the other checks of the run, which need every member.
        $context.Privileged.MemberMap.ContainsKey('CN=Domain Users,CN=Users,DC=contoso,DC=com') |
            Should -Be $true
        $context.BroadNote | Should -Match "$Note in the privileged group Print Operators"
    }

    It 'never trusts the Guest account, and names it' {
        Use-PermissionAd -Privileged @{
            User   = @((Get-FixtureObject -Name 'alice' -Rid '1100'),
                (Get-FixtureObject -Name 'Guest' -Rid '501'))
            Member = @{ 'Domain Admins' = @('alice', 'Guest') }
        }

        $context = Get-Context

        $context.TrustedSid.Contains("$script:domainSid-501") | Should -Be $false
        $context.BroadNote | Should -Match 'Guest is nested in the privileged group Domain Admins'
        $context.BroadNote | Should -Not -Match 'every'
    }

    It 'trusts a privileged group that was not returned' {
        Use-PermissionAd -Privileged @{
            Group = @(Get-FixtureGroup | Where-Object { $_.Name -ne 'Print Operators' }) }

        (Get-Context).TrustedSid.Contains('S-1-5-32-550') | Should -Be $true
    }

    It 'trusts <Sid>, which Windows gives rights by default' -ForEach @(
        @{ Sid = 'S-1-5-18' }, @{ Sid = 'S-1-5-9' }, @{ Sid = 'S-1-5-10' }
        @{ Sid = 'S-1-5-32-544' }, @{ Sid = 'S-1-5-21-1-2-3-516' }, @{ Sid = 'S-1-5-21-1-2-3-526' }
        @{ Sid = 'S-1-5-21-1-2-3-498' }, @{ Sid = 'S-1-5-21-1-2-3-527' }
    ) {
        Use-PermissionAd

        (Get-Context).TrustedSid.Contains($Sid) | Should -Be $true
    }

    It 'trusts the forest-wide groups of the forest root in a child domain, not of others' {
        Use-ChildDomain -Trust @([PSCustomObject]@{
                TrustPartner = 'root.com'; TrustAttributes = 0x20; Sid = $script:otherDomain })

        $context = Get-Context

        foreach ($rid in 498, 512, 516, 518, 519, 527) {
            $context.TrustedSid.Contains("$script:otherDomain-$rid") | Should -Be $true
            $context.TrustedSid.Contains("S-1-5-21-4-4-4-$rid") | Should -Be $false
        }
        $context.TrustedSid.Contains("$script:otherDomain-526") | Should -Be $false
        $context.ForestRootSid | Should -BeExactly $script:otherDomain
    }

    It 'is incomplete, with the reason, when the SID of the forest root is not known' {
        Use-ChildDomain -Trust @()

        $context = Get-Context

        $context.RootGap | Should -Match 'was not found among the trusts'
        $context.ListGap | Should -BeNullOrEmpty
        $context.TrustedSid.Contains("$script:domainSid-512") | Should -Be $true
    }

    It 'is incomplete, with the reason, when the list of privileged accounts is' {
        Use-PermissionAd -Privileged @{
            Member = @{ 'Domain Admins' = @('alice', 'CN=gone,DC=other,DC=com') }
        }

        $context = Get-Context

        $context.ListGap | Should -Match 'may be incomplete'
    }

    It 'names the partitions, or gives the reason to skip when the RootDSE does not' {
        Use-PermissionAd
        (Get-Context).NamingContext.Domain | Should -BeExactly $script:root

        Use-PermissionAd -State @{ RootDSE = $null }
        (Get-Context).Reason | Should -Match 'RootDSE does not name'
    }

    It 'gives the reason to skip when the groups that only the pack read cannot be completed' {
        Use-PermissionAd
        Mock Add-MtAnssiAdPackReadGroup -ModuleName Maester -MockWith { throw 'Down.' }

        (Get-Context).Reason | Should -Match 'Down\.'
    }

    It 'gives the reason to skip when the privileged accounts cannot be listed' {
        Use-PermissionAd -Privileged @{ User = @() }

        (Get-Context).Reason | Should -Not -BeNullOrEmpty
    }
}
