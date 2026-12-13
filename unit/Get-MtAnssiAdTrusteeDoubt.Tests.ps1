BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPermissionFixture.ps1"

    # Who the trustees of the cases are: a collected user and group, a SID of the domain and one of
    # another domain that were not collected, and a well-known one.
    $script:trustee = @{
        bob = "$script:domainSid-1102"; Ops = "$script:domainSid-1601"
        stranger = $script:stranger; foreign = "$script:otherDomain-1105"; network = 'S-1-5-20'
    }

    function Use-List {
        param([hashtable] $Member = @{}, [hashtable] $Set = @{}, [string[]] $NoSid = @(),
            [string] $Without, [string] $Uncollected, [hashtable] $Own = @{},
            [string[]] $Critical = @(), [object[]] $Also = @())
        $given = @{
            User   = @((Get-FixtureObject -Name 'alice' -Rid '1100'),
                (Get-FixtureObject -Name 'bob' -Rid '1102'))
            Group  = @(Get-FixtureGroup | Where-Object { $_.Name -ne $Without }) +
            @((Get-FixtureObject -Name 'Ops' -Rid '1601'),
                (Get-FixtureObject -Name 'Staff' -Rid '1602'),
                (Get-FixtureObject -Name 'Domain Users' -Rid '513')) +
            @(foreach ($item in $Also) { Get-FixtureObject @item })
            Member = @{ 'Domain Admins' = @('alice') }
        }
        foreach ($name in $Member.Keys) { $given.Member[$name] = $Member[$name] }
        foreach ($name in $Set.Keys) { $given[$name] = $Set[$name] }
        Use-PermissionAd -Privileged $given -Own $Own
        foreach ($item in @($script:fixtureState.Groups) + $script:fixtureState.Users) {
            if ($item.Name -in $NoSid) { $item.Sid = $null }
            if ($item.Name -in $Critical) {
                $item | Add-Member -NotePropertyName IsCriticalSystemObject -NotePropertyValue $true
            }
        }
        # The pack's own read still has the object that Maester did not return.
        $script:fixtureState.Groups = @($script:fixtureState.Groups |
                Where-Object { $_.Name -ne $Uncollected })
        $script:fixtureState.Users = @($script:fixtureState.Users |
                Where-Object { $_.Name -ne $Uncollected })
    }

    function Get-Doubt {
        InModuleScope Maester -Parameters @{
            State = $script:fixtureState; Trustee = $script:trustee } {
            param($State, $Trustee)
            $context = Get-MtAnssiAdPermissionContext -State $State
            $found = @{ Trusted = @($Trustee.Keys | Where-Object {
                        $context.TrustedSid.Contains($Trustee[$_]) }) }
            foreach ($name in $Trustee.Keys) {
                $found[$name] = Get-MtAnssiAdTrusteeDoubt -Context $context -Sid $Trustee[$name]
            }
            $found
        }
    }
}

Describe 'Get-MtAnssiAdTrusteeDoubt' {
    BeforeDiscovery {
        # S-1-5-21-1-2-3-1601 as the directory returns it.
        $script:opsSid = [byte[]](1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0,
            3, 0, 0, 0, 0x41, 6, 0, 0)
    }

    BeforeEach { Initialize-PrivilegedTest }

    It 'doubts <Who> when <Name>' -ForEach @(
        @{ Name = 'everything was read'; Who = 'nobody'; List = @{}; Doubt = @() }
        @{ Name = 'an account hides its primary group'; Who = 'that account only'
            List = @{ Set = @{ PrimaryGroup = @{ bob = $null } } }
            Doubt = @('bob'); Like = 'primary group' }
        @{ Name = 'an ordinary group hides its SID'; Who = 'nobody'
            List = @{ NoSid = 'Ops' }; Doubt = @() }
        @{ Name = 'a nested group hides its SID'; Who = 'uncollected SIDs of the domain'
            List = @{ NoSid = 'Ops'; Member = @{ 'Domain Admins' = @('alice', 'Ops') } }
            Doubt = @('stranger', 'Ops'); Like = 'Ops' }
        @{ Name = 'the primary group of bob is a nested group that hides its SID'; Like = 'Ops'
            Who = 'bob too'
            List = @{ NoSid = 'Ops'; Set = @{ PrimaryGroup = @{ bob = 1601 } }
                Member = @{ 'Domain Admins' = @('alice', 'Ops') } }
            Doubt = @('stranger', 'Ops', 'bob') }
        @{ Name = 'a group above bob was not returned'; Like = 'CN=gone'; Who = 'bob too'
            List = @{ Set = @{ MemberOf = @{ bob = @('Staff'); Staff = @('Secret') } }
                Member = @{ 'Domain Admins' = @('alice', 'CN=gone,CN=Users,DC=contoso,DC=com') } }
            Doubt = @('stranger', 'Ops', 'bob') }
        @{ Name = 'a group above bob hides its SID'; Like = 'CN=gone'; Who = 'bob too'
            List = @{ NoSid = 'Staff'; Set = @{ MemberOf = @{ bob = @('Staff') } }
                Member = @{ 'Domain Admins' = @('alice', 'CN=gone,CN=Users,DC=contoso,DC=com') } }
            Doubt = @('stranger', 'Ops', 'bob') }
        @{ Name = 'a group of bob hides its SID and no privileged group has a gap'; Who = 'nobody'
            List = @{ NoSid = 'Staff'; Set = @{ MemberOf = @{ bob = @('Staff') } } }; Doubt = @() }
        @{ Name = 'only the pack read Key Admins, without its SID'; Who = 'its members'
            Like = 'Key Admins'
            List = @{ Uncollected = 'Key Admins'; Also = @(@{ Name = 'Key Admins'; Rid = '526' })
                Own = @{ 'Key Admins' = @{ sAMAccountName = @('Key Admins') } }
                Member = @{ 'Key Admins' = @('bob') } }
            Doubt = @('bob') }
        @{ Name = 'that group is made by Windows, by its flag'; Who = 'its members'; Like = 'Ops'
            List = @{ Uncollected = 'Ops'; Member = @{ Ops = @('bob') }
                Own = @{ Ops = @{ isCriticalSystemObject = @('TRUE') } } }
            Doubt = @('bob') }
        @{ Name = 'a group made by Windows hides its SID and has uncollected members'
            Who = 'uncollected SIDs'; Like = 'CN=gone|CN=x,DC=other'
            List = @{ NoSid = 'Ops'; Critical = 'Ops'
                Own = @{ gone = @{ objectClass = @('top', 'contact') } }
                Member = @{
                    Ops = @('CN=x,DC=other,DC=com', 'CN=gone,CN=Users,DC=contoso,DC=com') } }
            Doubt = @('stranger', 'Ops', 'foreign') }
        @{ Name = 'a group made by Windows and a member of it hide their SIDs'; Like = 'CN=bob'
            Who = 'uncollected SIDs of the domain'
            List = @{ NoSid = 'Ops', 'bob'; Critical = 'Ops'; Member = @{ Ops = @('bob') } }
            Doubt = @('stranger', 'Ops', 'bob') }
        @{ Name = 'a privileged account hides its SID'; Who = 'uncollected SIDs of the domain'
            List = @{ NoSid = 'bob'; Member = @{ 'Domain Admins' = @('alice', 'bob') } }
            Doubt = @('stranger', 'bob'); Like = 'bob' }
        @{ Name = 'a member is of another domain'; Who = 'SIDs of other domains'
            List = @{ Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }
            Doubt = @('foreign'); Like = 'CN=x,DC=other,DC=com' }
        @{ Name = 'a member of the domain was not collected'
            Who = 'uncollected SIDs of the domain'
            List = @{ Member = @{
                    'Domain Admins' = @('alice', 'CN=gone,CN=Users,DC=contoso,DC=com') }
                Own = @{ gone = @{ objectClass = @('top', 'contact') } } }
            Doubt = @('stranger'); Like = 'CN=gone' }
        @{ Name = 'a member may be a hidden group, and the memberOf of bob names others only'
            Who = 'every principal but bob'; Like = 'CN=gone'
            List = @{ Set = @{ MemberOf = @{ bob = @('Staff') } }; Member = @{
                    'Domain Admins' = @('alice', 'CN=gone,CN=Users,DC=contoso,DC=com') } }
            Doubt = @('stranger', 'Ops') }
        @{ Name = 'the memberOf of bob names that hidden group'; Like = 'CN=gone'
            Who = 'bob too'
            List = @{ Set = @{ MemberOf = @{ bob = @('gone') } }; Member = @{
                    'Domain Admins' = @('alice', 'CN=gone,CN=Users,DC=contoso,DC=com') } }
            Doubt = @('stranger', 'Ops', 'bob') }
        @{ Name = 'that member is a group whose members the pack cannot read'; Like = 'CN=gone'
            Who = 'every principal'
            List = @{ Own = @{ gone = @{ objectClass = @('top', 'group') } }; Member = @{
                    'Domain Admins' = @('alice', 'CN=gone,CN=Users,DC=contoso,DC=com') } }
            Doubt = @('stranger', 'Ops', 'bob') }
        @{ Name = 'the primary group of bob is in that hidden group'; Like = 'CN=gone'
            Who = 'bob too'
            List = @{ Set = @{ PrimaryGroup = @{ bob = 1601 }
                    MemberOf = @{ bob = @('Staff'); Ops = @('gone') } }; Member = @{
                    'Domain Admins' = @('alice', 'CN=gone,CN=Users,DC=contoso,DC=com') } }
            Doubt = @('stranger', 'Ops', 'bob') }
        @{ Name = 'only the primary group of bob shows its memberOf'; Like = 'CN=gone'
            Who = 'bob, not that group'
            List = @{ Set = @{ PrimaryGroup = @{ bob = 1601 }; MemberOf = @{ Ops = @('Staff') } }
                Member = @{ 'Domain Admins' = @('alice', 'CN=gone,CN=Users,DC=contoso,DC=com') } }
            Doubt = @('stranger', 'bob') }
        @{ Name = 'a member is a user that only the pack read'; Like = 'CN=bob'
            Who = 'uncollected SIDs of the domain'
            List = @{ Uncollected = 'bob'; Member = @{ 'Domain Admins' = @('alice', 'bob') } }
            Doubt = @('stranger', 'bob') }
        @{ Name = 'a group of bob is in that hidden group'; Like = 'CN=gone'; Who = 'bob too'
            List = @{ Set = @{ MemberOf = @{ bob = @('Ops'); Ops = @('gone') } }; Member = @{
                    'Domain Admins' = @('alice', 'CN=gone,CN=Users,DC=contoso,DC=com') } }
            Doubt = @('stranger', 'Ops', 'bob') }
        @{ Name = 'a nested group was not collected, and the pack read it without its SID'
            Who = 'uncollected SIDs of the domain, not its members'; Like = 'Ops'
            List = @{ Uncollected = 'Ops'; Member = @{
                    'Domain Admins' = @('alice', 'Ops'); Ops = @('bob') } }
            Doubt = @('stranger', 'Ops'); Trusted = @('bob') }
        @{ Name = 'a nested group was not collected, and the pack read it with its SID'
            Who = 'nobody'
            List = @{ Uncollected = 'Ops'; Own = @{ Ops = @{ objectSid = @(, $script:opsSid) } }
                Member = @{ 'Domain Admins' = @('alice', 'Ops'); Ops = @('bob') } }
            Doubt = @(); Trusted = @('bob', 'Ops') }
        @{ Name = 'the pack alone read an account, without its primary group'; Like = 'CN=bob'
            Who = 'uncollected SIDs of the domain'
            List = @{ Uncollected = 'bob'; Set = @{ PrimaryGroup = @{ bob = $null } } }
            Doubt = @('stranger', 'bob') }
        @{ Name = 'a collected account hides its SID and its primary group'; Like = 'bob'
            Who = 'uncollected SIDs of the domain'
            List = @{ NoSid = 'bob'; Set = @{ PrimaryGroup = @{ bob = $null } } }
            Doubt = @('stranger', 'bob') }
        @{ Name = 'the pack alone read an ordinary account'; Who = 'nobody'
            List = @{ Uncollected = 'bob' }; Doubt = @() }
        @{ Name = 'an ordinary group with members hides its SID'; Who = 'nobody'
            List = @{ NoSid = 'Ops'; Member = @{ Ops = @('bob') } }; Doubt = @() }
        @{ Name = 'Key Admins hides its SID'; Who = 'its members'; Like = 'Key Admins'
            List = @{ NoSid = 'Key Admins'; Also = @(@{ Name = 'Key Admins'; Rid = '526' })
                Member = @{ 'Key Admins' = @('bob') } }
            Doubt = @('bob') }
        @{ Name = 'a group made by Windows hides its SID, and both Key Admins groups are known'
            Who = 'nobody'
            List = @{ NoSid = 'Ops'; Critical = 'Ops'; Member = @{ Ops = @('bob') }; Also = @(
                    @{ Name = 'Key Admins'; Rid = '526' }
                    @{ Name = 'Enterprise Key Admins'; Rid = '527' }) }
            Doubt = @() }
        @{ Name = 'an ordinary collected account hides only its SID'; Who = 'nobody'
            List = @{ NoSid = 'bob' }; Doubt = @() }
        @{ Name = 'a group made by Windows hides its SID'; Who = 'its members'; Like = 'Ops'
            List = @{ NoSid = 'Ops'; Critical = 'Ops'; Member = @{ Ops = @('bob') } }
            Doubt = @('bob') }
        @{ Name = 'a member is a foreign security principal'; Who = 'SIDs of other domains'
            List = @{ Member = @{ 'Domain Admins' = @('alice',
                        'CN=S-1-5-21-7-8-9-1200,CN=ForeignSecurityPrincipals,DC=contoso,DC=com') } }
            Doubt = @('foreign'); Like = 'S-1-5-21-7-8-9-1200' }
        @{ Name = 'a member is a well-known principal'; Who = 'that principal only'
            List = @{ Member = @{ 'Domain Admins' = @('alice',
                        'CN=S-1-5-20,CN=ForeignSecurityPrincipals,DC=contoso,DC=com') } }
            Doubt = @('network'); Like = 'S-1-5-20' }
        @{ Name = 'a member is Everyone'; Who = 'nobody'
            List = @{ Member = @{ 'Domain Admins' = @('alice',
                        'CN=S-1-1-0,CN=ForeignSecurityPrincipals,DC=contoso,DC=com') } }
            Doubt = @() }
        @{ Name = 'a privileged group hides members, and only bob shows its memberOf'
            Who = 'every principal but bob'; Like = 'Print Operators'
            List = @{ Set = @{ MemberOf = @{ alice = @('Print Operators'); bob = @('Staff') } } }
            Doubt = @('stranger', 'foreign', 'network', 'Ops') }
        @{ Name = 'the members of Domain Admins were not read'; Who = 'every account and group'
            List = @{ Member = @{ 'Domain Admins' = $null } }
            Doubt = @('bob', 'Ops', 'stranger', 'foreign', 'network'); Like = 'Domain Admins' }
        @{ Name = 'a privileged group was not returned'; Who = 'every account and group'
            List = @{ Without = 'Print Operators' }
            Doubt = @('bob', 'Ops', 'stranger', 'foreign', 'network'); Like = 'S-1-5-32-550' }
    ) {
        Use-List @List

        $found = Get-Doubt

        foreach ($name in $Trusted) { $found.Trusted | Should -Contain $name }
        foreach ($name in $script:trustee.Keys) {
            [bool]$found[$name] | Should -Be ($name -in $Doubt) -Because "$name`: $($found[$name])"
            if ($name -in $Doubt) { $found[$name] | Should -Match $Like }
        }
    }

    It 'doubts a collected account, with the error, when its memberOf cannot be read' {
        Use-List -Set @{ MemberOf = @{ alice = @('Print Operators') } }
        Mock Get-MtAnssiAdOwnMembership -ModuleName Maester -MockWith { throw 'Down.' }

        $found = Get-Doubt

        $found['bob'] | Should -Match 'could not be read \(Down\.\).*Print Operators'
    }

    It 'doubts only SIDs of other domains when the forest root is <Name>' -ForEach @(
        @{ Name = 'not known'; Trust = $false; Like = 'SID of the forest root domain' }
        @{ Name = 'another domain, whose Enterprise Admins cannot be followed'; Trust = $true
            Like = 'CN=Enterprise Admins' }
    ) {
        if ($Trust) { Use-ChildState }
        Use-List
        $script:fixtureState.Domain.Forest = 'root.com'

        $found = Get-Doubt

        $found['foreign'] | Should -Match $Like
        foreach ($name in 'bob', 'Ops', 'stranger', 'network') {
            $found[$name] | Should -BeNullOrEmpty -Because $name
        }
    }
}
