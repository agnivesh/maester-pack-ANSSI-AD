BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPermissionFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.013.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdDnsAdminsGroup {
        InModuleScope Maester { Test-MtAnssiAdDnsAdminsGroup }
    }

    # DnsAdmins with its members, its permissions, and the container of the DNS service.
    function Use-Target {
        param([hashtable[]] $Ace = @(), [hashtable] $Privileged = @{}, [object[]] $DnsMember = @(),
            [hashtable] $MemberOf = @{}, [hashtable] $Set = @{}, [switch] $NoGroup,
            [switch] $NoContainer)
        $given = $Privileged.Clone()
        $given.Group = @(Get-FixtureGroup) + @(Get-FixtureObject -Name 'Ops' -Rid '1601') +
        @(Get-FixtureObject -Name 'Domain Users' -Rid '513')
        if (-not $NoGroup) {
            $given.Group += Get-FixtureObject -Name 'DnsAdmins' -Rid '1101'
        }
        $given.User = @((Get-FixtureObject -Name 'alice' -Rid '1100'),
            (Get-FixtureObject -Name 'bob' -Rid '1102'))
        $member = @{ 'Domain Admins' = @('alice'); 'Ops' = @('bob') }
        foreach ($name in $Privileged.Member.Keys) { $member[$name] = $Privileged.Member[$name] }
        # An empty group is returned without its member attribute.
        $member['DnsAdmins'] = if ($DnsMember.Count -gt 0) { $DnsMember } else { $null }
        $given.Member = $member
        $given.MemberOf = $MemberOf
        Use-PermissionAd -Privileged $given -Object @(
            Get-DirectoryObject -Dn "CN=DnsAdmins,CN=Users,$script:root" -Class 'group' `
                -Ace $Ace @Set
            if (-not $NoContainer) {
                Get-DirectoryObject -Dn "CN=MicrosoftDNS,CN=System,$script:root" -Class 'container'
            })
    }
}

Describe 'Test-MtAnssiAdDnsAdminsGroup' {
    BeforeEach { Initialize-PrivilegedTest }

    It 'passes in a child domain, although the administrators of the root are not collected' {
        Use-ChildState
        Use-Target

        Test-MtAnssiAdDnsAdminsGroup | Should -Be $true

        Assert-Detail -Without 'may be incomplete'
    }

    It 'passes with the default descriptor and <Name>' -ForEach @(
        @{ Name = 'no member, and states the limit'; Member = @(); Like = 'taken as empty' }
        @{ Name = 'a privileged member only'; Member = @('alice'); Like = 'DnsAdmins' }
    ) {
        Use-Target -DnsMember $Member

        Test-MtAnssiAdDnsAdminsGroup | Should -Be $true

        Assert-Detail -Result $Like -Severity 'Critical'
    }

    It 'fails for a member that is not privileged, <Name>' -ForEach @(
        @{ Name = 'direct'; Set = @{ DnsMember = @('bob') } }
        @{ Name = 'nested'; Set = @{ DnsMember = @('Ops') } }
        @{ Name = 'shown only by its memberOf attribute'
            Set = @{ MemberOf = @{ 'bob' = @('DnsAdmins') } } }
        @{ Name = 'through its primary group'
            Set = @{ Privileged = @{ PrimaryGroup = @{ 'bob' = 1101 } } } }
    ) {
        Use-Target @Set

        Test-MtAnssiAdDnsAdminsGroup | Should -Be $false

        Assert-Detail -Result '\| CN=DnsAdmins,CN=Users \| bob \| Member \| Critical \|'
    }

    It '<Verdict> in a child domain for a member <Name>' -ForEach @(
        @{ Verdict = 'passes'; Name = 'in Enterprise Admins of the root'; Expected = $true
            MemberOf = @{ bob = @('CN=Enterprise Admins,CN=Users,DC=root,DC=com') } }
        @{ Verdict = 'fails'; Name = 'that shows no group'; Expected = $false; MemberOf = @{} }
        @{ Verdict = 'fails'; Name = 'whose groups cannot be read'; Expected = $false
            MemberOf = @{}; Down = $true }
    ) {
        Use-ChildState
        Use-Target -DnsMember @('bob') -MemberOf $MemberOf
        if ($Down) {
            Mock Search-MtAnssiAdDnReference -ModuleName Maester -ParameterFilter {
                $Attribute -eq 'memberOf' } -MockWith { throw 'Down.' }
        }

        Test-MtAnssiAdDnsAdminsGroup | Should -Be $Expected

        if (-not $Expected) { Assert-Detail -Result '\| bob \| Member \|' }
        if ($Down) {
            Assert-Detail -Result 'Down\\?\..*administrator through a group of the forest'
        }
    }

    It 'fails for <Right> on the group held by an account that is not privileged' -ForEach @(
        @{ Right = 'WriteMember'
            Ace = @{ Mask = 0x20; ObjectType = 'bf9679c0-0de6-11d0-a285-00aa003049e2' } }
        @{ Right = 'GenericAll'; Ace = @{ Mask = 0xF01FF } }
        @{ Right = 'WriteManagedBy'
            Ace = @{ Mask = 0x20; ObjectType = '0296c120-40da-11d1-a9c0-0000f80367c1' } }
    ) {
        Use-Target -Ace (Get-StrangerAce @Ace)

        Test-MtAnssiAdDnsAdminsGroup | Should -Be $false

        Assert-Detail -Result "\| $Right \| Critical \|"
    }

    It 'is skipped for a member of another domain, and names it' {
        Use-Target -DnsMember @('CN=x,DC=other,DC=com')

        Test-MtAnssiAdDnsAdminsGroup | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'may be legitimate[\s\S]*\| CN=x,DC=other,DC=com \| Member \|'
    }

    It 'fails for <Name> as a member, even with an incomplete list' -ForEach @(
        @{ Name = 'Everyone'; Sid = 'S-1-1-0' }
        @{ Name = 'Authenticated Users'; Sid = 'S-1-5-11' }
    ) {
        $privileged = @{ Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }
        Use-Target -Privileged $privileged `
            -DnsMember @("CN=$Sid,CN=ForeignSecurityPrincipals,$script:root")

        Test-MtAnssiAdDnsAdminsGroup | Should -Be $false

        Assert-Detail -Result "\| $Name \| Member \| Critical \|"
    }

    It 'fails for Domain Users nested in the group, even with an incomplete list' {
        Use-ChildState
        Use-Target -DnsMember @('Domain Users')

        Test-MtAnssiAdDnsAdminsGroup | Should -Be $false

        Assert-Detail -Result (
            '^\*\*1 non-privileged permission\(s\) found\*\*[\s\S]*' +
            '\| Domain Users \| Member \| Critical \|')
    }

    It 'does not list the accounts of a nested Domain Users that only the pack read' {
        Use-Target -DnsMember @('Domain Users')
        $script:fixtureState.Users = @($script:fixtureState.Users |
                Where-Object { $_.Name -ne 'bob' })

        Test-MtAnssiAdDnsAdminsGroup | Should -Be $false

        Assert-Detail -Result '^\*\*1 non-privileged permission\(s\) found\*\*' `
            -Without 'CN=bob|may be legitimate'
    }

    It 'fails for a member that is privileged only through a group of ordinary accounts' {
        Use-Target -DnsMember @('bob') -Privileged @{
            Member = @{ 'Print Operators' = @('Domain Users') } }

        Test-MtAnssiAdDnsAdminsGroup | Should -Be $false

        Assert-Detail -Result '\| bob \| Member \|[\s\S]*Domain Users[^|]*Print Operators'
    }

    It 'names an account of another forest by its SID, and is skipped' {
        $sid = "$script:otherDomain-1105"
        Use-Target -DnsMember @("CN=$sid,CN=ForeignSecurityPrincipals,$script:root")

        Test-MtAnssiAdDnsAdminsGroup | Should -BeNullOrEmpty

        Assert-Detail -Skipped "may be legitimate[\s\S]*\| $sid \| Member \|"
    }

    It 'accepts a member that Windows trusts by default' {
        Use-Target -DnsMember @("CN=S-1-5-9,CN=ForeignSecurityPrincipals,$script:root")

        Test-MtAnssiAdDnsAdminsGroup | Should -Be $true
    }

    It 'is skipped when the permissions of the group are hidden' {
        Use-Target -Set @{ NoDescriptor = $true }

        Test-MtAnssiAdDnsAdminsGroup | Should -BeNullOrEmpty
    }

    It 'is skipped when <Name>' -ForEach @(
        @{ Name = 'the primary group of an account was not read'; Primary = $null; Sid = '1101'
            Like = '1 users or computers have a primary group that was not read' }
        @{ Name = 'Maester did not return an account that has it as primary group'
            Primary = 1101; Sid = '1101'; Gone = $true
            Like = 'may be legitimate[\s\S]*\| CN=bob,CN=Users,DC=contoso,DC=com \| Member \|' }
        @{ Name = 'the group was returned without its SID'; Primary = 513; Sid = $null
            Like = 'SID of 1 groups was not read \(DnsAdmins' }
    ) {
        Use-Target -NoContainer:($null -eq $Sid) -Privileged @{ PrimaryGroup = @{ bob = $Primary } }
        if ($Gone) {
            $script:fixtureState.Users = @($script:fixtureState.Users |
                    Where-Object { $_.Name -ne 'bob' })
        }
        if (-not $Sid) {
            $script:fixtureState.Groups.Where({ $_.Name -eq 'DnsAdmins' })[0].Sid = $null
        }

        Test-MtAnssiAdDnsAdminsGroup | Should -BeNullOrEmpty

        Assert-Detail -Skipped $Like
    }

    It 'is skipped for a member whose SID was not read, and names it' {
        Use-Target -DnsMember @('bob')
        $script:fixtureState.Users.Where({ $_.Name -eq 'bob' })[0].Sid = $null

        Test-MtAnssiAdDnsAdminsGroup | Should -BeNullOrEmpty

        Assert-Detail -Skipped '\| CN=bob,CN=Users,DC=contoso,DC=com \| Member \|.*SID was not read'
    }

    It 'is skipped when a nested group returned no SID, so its primary members are unknown' {
        Use-Target -DnsMember @('Ops') -Privileged @{ Member = @{ Ops = @('alice') } }
        $script:fixtureState.Groups.Where({ $_.Name -eq 'Ops' })[0].Sid = $null

        Test-MtAnssiAdDnsAdminsGroup | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'SID of 1 groups was not read \(Ops'
    }

    It 'uses the SID of the group that only the pack could read' {
        Use-Target -Privileged @{ PrimaryGroup = @{ bob = 1101 } }
        $script:fixtureState.Groups.Where({ $_.Name -eq 'DnsAdmins' })[0].Sid = $null
        # S-1-5-21-1-2-3-1101
        $script:own[(Get-FixtureDn 'DnsAdmins')] = @{ objectSid = @(, [byte[]](1, 5, 0, 0, 0, 0, 0,
                    5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0x4d, 4, 0, 0)) }

        Test-MtAnssiAdDnsAdminsGroup | Should -Be $false

        Assert-Detail -Result '\| bob \| Member \|' -Without 'SID of'
    }

    It 'fails for an ordinary member although the permissions cannot be read' {
        Use-Target -DnsMember @('bob')
        Mock Search-MtAnssiAdObjectSecurity -ModuleName Maester -MockWith { throw 'Down.' }

        Test-MtAnssiAdDnsAdminsGroup | Should -Be $false

        Assert-Detail -Result '\| bob \| Member \|' `
            -Without 'No DnsAdmins groups|The permissions of DnsAdmins were read'
        Assert-Detail -Result 'Down\.'
    }

    It 'names a group without account name and SID by its other name' {
        Use-Target -DnsMember @('Ops') -Privileged @{ Member = @{ Ops = @('alice') } }
        $group = $script:fixtureState.Groups.Where({ $_.Name -eq 'Ops' })[0]
        $group.Sid = $null
        $group.SamAccountName = $null

        Test-MtAnssiAdDnsAdminsGroup | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'SID of 1 groups was not read \(Ops\)'
    }

    It 'names a nested group that returned no member' {
        Use-Target -DnsMember @('Ops') -Privileged @{ Member = @{ Ops = $null } }

        Test-MtAnssiAdDnsAdminsGroup | Should -Be $true

        Assert-Detail -Result '1 nested groups returned no member and were taken as empty \(Ops'
    }

    It 'passes when there is neither a DnsAdmins group nor a MicrosoftDNS container' {
        Use-Target -NoGroup -NoContainer

        Test-MtAnssiAdDnsAdminsGroup | Should -Be $true

        Assert-Detail -Result 'no group named DnsAdmins'
    }

    It 'is skipped with the error when there is no group and the container cannot be read' {
        Use-Target -NoGroup -NoContainer
        Mock Search-MtAnssiAdObjectSecurity -ModuleName Maester -MockWith { throw 'Down.' }

        Test-MtAnssiAdDnsAdminsGroup | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'Down\.' -Without 'was not found'
    }

    It 'is skipped when a privileged member shows that others may be hidden' {
        Use-Target -MemberOf @{ 'alice' = @('DnsAdmins') }

        Test-MtAnssiAdDnsAdminsGroup | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'The members of DnsAdmins may be incomplete'
    }

    It 'is skipped when only the group is missing' {
        Use-Target -NoGroup

        Test-MtAnssiAdDnsAdminsGroup | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'DnsAdmins was not found'
    }

    Context 'a group that Maester did not return' {
        BeforeAll {
            # The group as the search by account name finds it; Value replaces its attributes, and
            # the search by class and Maester do not return it.
            function Use-HiddenGroup {
                [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
                    'PSReviewUnusedParameter', 'Value',
                    Justification = 'The mock uses it through a script variable.')]
                param([hashtable] $Value = @{}, [hashtable] $Target = @{})
                $script:found = @{ objectSid = @(, [Convert]::FromHexString(
                            '0105000000000005150000000100000002000000030000004d040000')) }
                foreach ($key in $Value.Keys) { $script:found[$key] = $Value[$key] }
                Use-Target -NoGroup @Target
                if (-not $Value.objectClass) {
                    foreach ($item in $script:directory) {
                        if ($item.DistinguishedName -like 'CN=DnsAdmins,*') {
                            $item.Attribute.Remove('objectClass')
                        }
                    }
                }
                Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
                    $Filter -eq '(sAMAccountName=DnsAdmins)'
                } -MockWith {
                    [PSCustomObject]@{
                        DistinguishedName = 'CN=DnsAdmins,CN=Users,DC=contoso,DC=com'
                        Attribute         = $script:found }
                }
            }
        }

        It 'is skipped and names it when it hides its class, container: <Container>' -ForEach @(
            @{ Container = $false }, @{ Container = $true }
        ) {
            Use-HiddenGroup -Target @{ NoContainer = -not $Container }

            Test-MtAnssiAdDnsAdminsGroup | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'only by its account name \(CN=DnsAdmins,CN=Users'
        }

        It 'is skipped when only the search of the pack returns it, with its class' {
            Use-HiddenGroup -Value @{ objectClass = @('top', 'group') }

            Test-MtAnssiAdDnsAdminsGroup | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'only by its account name' -Without 'hides its class'
        }

        It 'fails all the same for <Name>' -ForEach @(
            @{ Name = 'a member that is not privileged'; Like = 'bob \| Member'
                Value = @{ member = @('CN=bob,CN=Users,DC=contoso,DC=com') } }
            @{ Name = 'a nested member'; Like = 'bob \| Member'
                Value = @{ member = @('CN=Ops,CN=Users,DC=contoso,DC=com') } }
            @{ Name = 'a member that only memberOf shows'; Like = 'bob \| Member'
                Target = @{ MemberOf = @{ bob = @('DnsAdmins') } } }
            @{ Name = 'a member through its primary group'; Like = 'bob \| Member'
                Target = @{ Privileged = @{ PrimaryGroup = @{ bob = 1101 } } } }
            @{ Name = 'a right on it'; Like = 'GenericAll'
                Target = @{ Ace = @(@{ Type = 0; Flags = 0; Mask = 0xF01FF
                            Sid = 'S-1-5-21-1-2-3-1500' }) } }
            @{ Name = 'its owner, who can hide the class'; Like = 'Owner'
                Owner = 'S-1-5-21-1-2-3-1500' }
        ) {
            if (-not $Value) { $Value = @{} }
            if (-not $Target) { $Target = @{} }
            Use-HiddenGroup -Value $Value -Target $Target
            if ($Owner) {
                $script:directory = @(Get-DirectoryObject -Class $null -Default 'group' `
                        -Dn "CN=DnsAdmins,CN=Users,$script:root" -Owner $Owner)
            }

            Test-MtAnssiAdDnsAdminsGroup | Should -Be $false

            Assert-Detail -Result "\| $Like \| Critical \|"
            Assert-Detail -Result 'only by its account name'
        }

        It 'does not call the group empty when only memberOf shows a member' {
            Use-HiddenGroup -Value @{ objectClass = @('top', 'group') } `
                -Target @{ MemberOf = @{ bob = @('DnsAdmins') } }
            # The search by class of the run returned the group, without a member attribute.
            Mock Get-MtAnssiAdGroupWithoutMember -ModuleName Maester -MockWith {
                'CN=DnsAdmins,CN=Users,DC=contoso,DC=com'
            }

            Test-MtAnssiAdDnsAdminsGroup | Should -Be $false

            Assert-Detail -Result 'bob \| Member' -Without 'taken as empty'
        }

        It 'names an account that hides its class, with the primary group <Name>' -ForEach @(
            @{ Name = 'DnsAdmins'; Rid = 1101; Value = @{} }
            @{ Name = 'Ops, nested in it'; Rid = 1601
                Value = @{ member = @('CN=Ops,CN=Users,DC=contoso,DC=com') } }
        ) {
            $script:unseen = @(@{ Name = 'ghost'; PrimaryGroup = $Rid })
            Use-HiddenGroup -Value $Value

            $null = Test-MtAnssiAdDnsAdminsGroup

            Should -Invoke Add-MtTestResultDetail -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                "$Result$SkippedCustomReason" -match 'CN=ghost,CN=Users' -and
                "$Result$SkippedCustomReason" -notmatch 'DnsAdmins returned no member' }
            InModuleScope Maester {
                $script:MtAnssiAdMemberCache.Data.PrimaryGroup.Keys | Should -Not -Match 'ghost'
            }
        }

        It 'does not search by primary group when the SID of the group was not read' {
            Use-HiddenGroup -Value @{ objectSid = @() }

            Test-MtAnssiAdDnsAdminsGroup | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'the SID of 1 groups was not read'
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly `
                -ParameterFilter { $Filter -match 'primaryGroupID=(1101)?\)' }
        }

        It 'does not call a nested group empty when only memberOf shows a member' {
            Use-HiddenGroup -Value @{ member = @('CN=Ops,CN=Users,DC=contoso,DC=com') } `
                -Target @{ Privileged = @{ Member = @{ Ops = $null } }
                MemberOf = @{ bob = @('Ops') } }
            Mock Get-MtAnssiAdGroupWithoutMember -ModuleName Maester -MockWith {
                'CN=Ops,CN=Users,DC=contoso,DC=com'
            }

            Test-MtAnssiAdDnsAdminsGroup | Should -Be $false

            Assert-Detail -Result 'bob \| Member' -Without 'returned no member'
            InModuleScope Maester {
                $name = 'CN=Ops,CN=Users,DC=contoso,DC=com'
                $script:MtAnssiAdMemberCache.Data.NoMember.Contains($name) | Should -BeTrue
            }
        }

        It 'still says that a nested group without any member was taken as empty' {
            Use-HiddenGroup -Value @{ member = @('CN=Ops,CN=Users,DC=contoso,DC=com',
                    'CN=bob,CN=Users,DC=contoso,DC=com') } `
                -Target @{ Privileged = @{ Member = @{ Ops = $null } } }

            Test-MtAnssiAdDnsAdminsGroup | Should -Be $false

            Assert-Detail -Result 'Ops.*returned no member|returned no member.*Ops'
        }

        It 'does not take <Name> for the group' -ForEach @(
            @{ Name = 'a user with that name'; Value = @{ objectClass = @('top', 'user') } }
            @{ Name = 'a user that hides its class'; Value = @{ sAMAccountType = @('805306368') } }
        ) {
            Use-HiddenGroup -Value $Value -Target @{ NoContainer = $true }

            Test-MtAnssiAdDnsAdminsGroup | Should -Be $true

            Assert-Detail -Result 'no group named DnsAdmins'
        }

        It 'is skipped with the error when the search for it fails' {
            Use-HiddenGroup -Target @{ NoContainer = $true }
            Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
                $Filter -eq '(sAMAccountName=DnsAdmins)'
            } -MockWith { throw 'Down.' }

            Test-MtAnssiAdDnsAdminsGroup | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'DnsAdmins.*Down'
        }

        It 'does not change the members kept for the other checks of the run' {
            Use-HiddenGroup -Value @{ member = @('CN=bob,CN=Users,DC=contoso,DC=com') }

            $null = Test-MtAnssiAdDnsAdminsGroup

            InModuleScope Maester {
                $data = $script:MtAnssiAdMemberCache.Data
                $name = 'CN=DnsAdmins,CN=Users,DC=contoso,DC=com'
                $data.Member.ContainsKey($name) | Should -BeFalse
                $data.HiddenCount.ContainsKey($name) | Should -BeFalse
                $data.NoMember.Contains($name) | Should -BeFalse
            }
        }
    }

    Context 'List Object mode' {
        It 'is skipped when dSHeuristics turns the mode on' {
            Use-Target
            $script:fixtureState.Configuration.DsHeuristics = '001'

            Test-MtAnssiAdDnsAdminsGroup | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'List Object mode is enabled'
            Should -Invoke Get-MtADDomainState -ModuleName Maester -ParameterFilter {
                $Categories -contains 'Configuration' }
        }

        It 'passes without a List Object note when dSHeuristics returned no value' {
            Use-Target
            $script:fixtureState.Configuration.DsHeuristics = $null

            Test-MtAnssiAdDnsAdminsGroup | Should -Be $true

            Assert-Detail -Without 'List Object mode'
        }

        It 'passes without a List Object note when the group is missing' {
            Use-Target -NoGroup -NoContainer
            $script:fixtureState.Configuration.DsHeuristics = $null

            Test-MtAnssiAdDnsAdminsGroup | Should -Be $true

            Assert-Detail -Result 'no group named DnsAdmins' -Without 'List Object mode'
        }

        It 'does not take a missing group for a domain without DNS when the mode is on' {
            Use-Target -NoGroup -NoContainer
            $script:fixtureState.Configuration.DsHeuristics = '001'

            Test-MtAnssiAdDnsAdminsGroup | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'List Object mode is enabled'
        }

        It 'fails for a right all the same' {
            Use-Target -Ace (Get-StrangerAce)
            $script:fixtureState.Configuration.DsHeuristics = '001'

            Test-MtAnssiAdDnsAdminsGroup | Should -Be $false

            Assert-Detail -Result 'List Object mode is enabled'
        }
    }

    Context 'data that could not be read' {
        It 'is skipped when the privileged accounts cannot be listed' {
            Use-PermissionAd -Privileged @{ User = @() }

            Test-MtAnssiAdDnsAdminsGroup | Should -BeNullOrEmpty
        }

        It 'is skipped with the error when the directory cannot be read' {
            Use-Target
            Mock Search-MtAnssiAdObjectSecurity -ModuleName Maester -MockWith { throw 'Down.' }

            Test-MtAnssiAdDnsAdminsGroup | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'Down\.'
        }

        It 'names a right that may be legitimate, and is skipped, with an incomplete list' {
            $privileged = @{ Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }
            Use-Target -Ace (
                Get-StrangerAce -Sid "$script:otherDomain-1105") -Privileged $privileged

            Test-MtAnssiAdDnsAdminsGroup | Should -BeNullOrEmpty

            Assert-Detail `
                -Skipped "may be legitimate[\s\S]*\| $script:otherDomain-1105 \| GenericAll \|"
        }

        It 'fails for <Name> even with an incomplete list' -ForEach @(
            @{ Name = 'everyone'; Sid = 'S-1-5-11' }
            @{ Name = 'an account of the domain'; Sid = 'S-1-5-21-1-2-3-1500' }
        ) {
            $privileged = @{ Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }
            Use-Target -Ace (Get-StrangerAce -Sid $Sid) -Privileged $privileged

            Test-MtAnssiAdDnsAdminsGroup | Should -Be $false
        }
    }
}
