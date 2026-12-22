BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPermissionFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.023.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdDcPermission {
        InModuleScope Maester { Test-MtAnssiAdDcPermission }
    }

    $script:dc = Get-FixtureController -Name 'DC1' -Rid '1001'
    $script:rodc = Get-FixtureController -Name 'RODC1' -Rid '1002' -ReadOnly
    # The same account as Maester returns it without its flags and managedBy.
    $script:bare = (Get-FixtureController -Name 'RODC1' -Rid '1002' -ReadOnly).Computer
    $script:bare.UserAccountControl = $null

    function Use-Target {
        param([hashtable[]] $Ace = @(), [hashtable] $Privileged = @{}, [hashtable[]] $RodcAce = @(),
            [string] $ManagedBy, [hashtable] $Set = @{}, [switch] $HideRodc, [switch] $UnseenRodc,
            [switch] $WritableEntry, [switch] $BareRodc, [object[]] $Entry = @(),
            [string] $Creator = "$script:domainSid-512")
        $rodc = Get-FixtureController -Name 'RODC1' -Rid '1002' -ReadOnly -ManagedBy $ManagedBy
        if ($WritableEntry) { $rodc.Entry.IsReadOnly = $false }
        $given = $Privileged.Clone()
        $given.User = @((Get-FixtureObject -Name 'alice' -Rid '1100'),
            (Get-FixtureObject -Name 'bob' -Rid '1102'))
        $given.Computer = @($script:dc.Computer
            if ($BareRodc) { $script:bare } elseif (-not ($HideRodc -or $UnseenRodc)) {
                $rodc.Computer })
        $made = ConvertFrom-FixtureSddl -RootSid $script:rootSid -Creator $Creator `
            -Sddl $script:defaultSddl['computer']
        $common = @{ Class = 'user', 'computer'; Default = 'none' }
        Use-PermissionAd -Privileged $given -State @{
            DomainControllers = @($script:dc.Entry, $rodc.Entry) + $Entry
        } -Object @(
            Get-DirectoryObject -Dn $script:dc.Computer.DistinguishedName @common `
                -Ace (@($made) + $Ace) @Set
            Get-DirectoryObject -Dn $rodc.Computer.DistinguishedName @common `
                -Ace (@($made) + $RodcAce) `
                -Attribute @{
                    managedBy          = @($ManagedBy | Where-Object { $_ })
                    userAccountControl = @('83890176') } |
                Where-Object { -not $HideRodc })
    }
}

Describe 'Test-MtAnssiAdDcPermission' {
    BeforeEach { Initialize-PrivilegedTest }

    It 'passes in a child domain, although the administrators of the root are not collected' {
        Use-ChildState
        Use-Target

        Test-MtAnssiAdDcPermission | Should -Be $true

        Assert-Detail -Without 'may be incomplete'
    }

    It 'passes with the default descriptor that Microsoft documents' {
        Use-Target

        Test-MtAnssiAdDcPermission | Should -Be $true

        Assert-Detail -Result 'on the 2 domain controller objects' -Severity 'Critical'
    }

    It 'fails for full control held by an account that is not privileged' {
        Use-Target -Ace (Get-StrangerAce)

        Test-MtAnssiAdDcPermission | Should -Be $false

        Assert-Detail -Result '\| CN=DC1,OU=Domain Controllers \|' -Severity 'Critical'
    }

    It 'reports the account that created the computer when it is not privileged' {
        Use-Target -Creator $script:stranger

        Test-MtAnssiAdDcPermission | Should -Be $false

        Assert-Detail -Result '\| ResourceDelegation \| Critical \|'
    }

    It 'ignores a right on group members, which a computer does not have' {
        Use-Target -Ace (Get-StrangerAce -Mask 0x20 `
                -ObjectType 'bf9679c0-0de6-11d0-a285-00aa003049e2')

        Test-MtAnssiAdDcPermission | Should -Be $true
    }

    It 'rates the right to write managedBy as <Level> on <On>' -ForEach @(
        @{ On = 'a read-only domain controller'; Parameter = 'RodcAce'; Level = 'Critical' }
        @{ On = 'another domain controller'; Parameter = 'Ace'; Level = 'High' }
    ) {
        $splat = @{ $Parameter = Get-StrangerAce -Mask 0x20 `
                -ObjectType '0296c120-40da-11d1-a9c0-0000f80367c1' }
        Use-Target @splat

        Test-MtAnssiAdDcPermission | Should -Be $false

        Assert-Detail -Result "\| WriteManagedBy \| $Level \|" -Severity $Level
    }

    It 'rates a write of <Attr> as <Level>' -ForEach @(
        @{ Attr = 'userAccountControl'; Guid = 'bf967a68-0de6-11d0-a285-00aa003049e2'
            Right = 'WriteUserAccountControl'; Level = 'Critical' }
        @{ Attr = 'scriptPath'; Guid = 'bf9679a8-0de6-11d0-a285-00aa003049e2'
            Right = 'WriteScriptPath'; Level = 'High' }
        @{ Attr = 'userPrincipalName'; Guid = '28630ebb-41d5-11d1-a9c1-0000f80367c1'
            Right = 'WriteUserPrincipalName'; Level = 'High' }
    ) {
        Use-Target -Ace (Get-StrangerAce -Mask 0x20 -ObjectType $Guid)

        Test-MtAnssiAdDcPermission | Should -Be $false

        Assert-Detail -Result "\| $Right \| $Level \|" -Severity $Level
    }

    It 'fails for a manager of a read-only domain controller who is not privileged' {
        Use-Target -ManagedBy "CN=bob,CN=Users,$script:root"

        Test-MtAnssiAdDcPermission | Should -Be $false

        Assert-Detail -Result '\| CN=RODC1,OU=Domain Controllers \| bob \| ManagedBy \| Critical'
    }

    It '<Verdict> in a child domain for a manager <Name>' -ForEach @(
        @{ Verdict = 'passes'; Name = 'in Enterprise Admins of the root'; Expected = $true
            MemberOf = @{ bob = @('CN=Enterprise Admins,CN=Users,DC=root,DC=com') } }
        @{ Verdict = 'fails'; Name = 'that shows no group'; Expected = $false; MemberOf = @{} }
        @{ Verdict = 'fails'; Name = 'whose groups cannot be read'; Expected = $false
            MemberOf = @{}; Down = $true }
    ) {
        Use-ChildState
        Use-Target -ManagedBy "CN=bob,CN=Users,$script:root" -Privileged @{ MemberOf = $MemberOf }
        if ($Down) {
            Mock Search-MtAnssiAdDnReference -ModuleName Maester -ParameterFilter {
                $Attribute -eq 'memberOf' } -MockWith { throw 'Down.' }
        }

        Test-MtAnssiAdDcPermission | Should -Be $Expected

        if (-not $Expected) { Assert-Detail -Result '\| bob \| ManagedBy \|' }
        if ($Down) {
            Assert-Detail -Result 'Down\\?\..*administrator through a group of the forest'
        }
    }

    It 'accepts a privileged manager' {
        Use-Target -ManagedBy "CN=alice,CN=Users,$script:root"

        Test-MtAnssiAdDcPermission | Should -Be $true
    }

    It 'is skipped for a manager that was not collected, and names it' {
        Use-Target -ManagedBy 'CN=x,DC=other,DC=com'

        Test-MtAnssiAdDcPermission | Should -BeNullOrEmpty

        Assert-Detail -Skipped `
            'may be legitimate[\s\S]*CN=RODC1[^|]*\| CN=x,DC=other,DC=com \| ManagedBy \|'
    }

    It 'is skipped when the permissions of a controller are hidden' {
        Use-Target -Set @{ NoDescriptor = $true }

        Test-MtAnssiAdDcPermission | Should -BeNullOrEmpty

        Assert-Detail -Skipped '1 of 2 domain controller objects'
    }

    It 'judges the manager of an RODC that only the pack can see' {
        Use-Target -UnseenRodc -ManagedBy 'CN=bob,CN=Users,DC=contoso,DC=com' -RodcAce (
            Get-StrangerAce -Mask 0x20 -ObjectType '0296c120-40da-11d1-a9c0-0000f80367c1')

        Test-MtAnssiAdDcPermission | Should -Be $false

        Assert-Detail -Result '\| bob \| ManagedBy \| Critical \|'
        Assert-Detail -Result '\| WriteManagedBy \| Critical \|'
    }

    It 'knows such an RODC by its flags when its entry says otherwise' {
        Use-Target -UnseenRodc -WritableEntry -ManagedBy 'CN=bob,CN=Users,DC=contoso,DC=com'

        Test-MtAnssiAdDcPermission | Should -Be $false
    }

    It 'uses the flags and manager that the pack read when Maester has none' {
        Use-Target -BareRodc -WritableEntry -ManagedBy 'CN=bob,CN=Users,DC=contoso,DC=com'

        Test-MtAnssiAdDcPermission | Should -Be $false

        Assert-Detail -Result (
            '^\*\*1 non-privileged permission\(s\) found\*\*[\s\S]*' +
            '\| bob \| ManagedBy \| Critical \|')
    }

    It 'fails for writing <Name> of an RODC, not of a writable controller' -ForEach @(
        @{ Name = 'msDS-RevealOnDemandGroup'; Type = '303d9f4a-1dd6-4b38-8fc5-33afe8c988ad' }
        @{ Name = 'msDS-NeverRevealGroup'; Type = '15585999-fd49-4d66-b25d-eeb96aba8174' }
    ) {
        $ace = Get-StrangerAce -Mask 0x20 -ObjectType $Type
        Use-Target -Ace $ace -RodcAce $ace

        Test-MtAnssiAdDcPermission | Should -Be $false

        Assert-Detail -Severity 'High' -Result (
            '^\*\*1 non-privileged permission\(s\) found\*\*[\s\S]*' +
            'CN=RODC1[^|]*\| [^|]*\| WriteRevealGroup \| High \|')
    }

    It 'reports the manager of an RODC once when Maester returned it too' {
        Use-Target -ManagedBy 'CN=bob,CN=Users,DC=contoso,DC=com'

        Test-MtAnssiAdDcPermission | Should -Be $false

        Assert-Detail -Result '^\*\*1 non-privileged permission\(s\) found\*\*'
    }

    It 'is skipped for a domain controller entry that names no computer account' {
        $lost = (Get-FixtureController -Name 'DC_2' -Rid '1002').Entry
        $lost.ServerReference = ''
        Use-Target -Entry $lost

        Test-MtAnssiAdDcPermission | Should -BeNullOrEmpty

        Assert-Detail -Skipped '1 domain controller entries .*CN=DC\\_2,CN=Servers,CN=Paris'
    }

    It 'does not need the site of a domain controller' {
        $odd = (Get-FixtureController -Name 'DC1' -Rid '1001').Entry
        $odd.DistinguishedName = 'CN=NTDS Settings,CN=DC1,CN=Odd'
        Use-Target -Entry $odd

        Test-MtAnssiAdDcPermission | Should -Be $true
    }

    It 'is skipped for a domain controller whose computer object is hidden, and names it' {
        Use-Target -HideRodc

        Test-MtAnssiAdDcPermission | Should -BeNullOrEmpty

        Assert-Detail -Skipped '1 of 2 domain controller objects .*CN=RODC1.*Not found'
    }

    It 'is skipped when no domain controller was collected' {
        Use-PermissionAd -State @{ DomainControllers = @() }

        Test-MtAnssiAdDcPermission | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'No DomainControllers returned'
    }

    It 'is skipped when the domain controllers were not returned' {
        Use-PermissionAd -State @{ DomainControllers = $null }

        Test-MtAnssiAdDcPermission | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'DomainControllers not returned'
    }

    Context 'data that could not be read' {
        It 'is skipped when the privileged accounts cannot be listed' {
            Use-PermissionAd -Privileged @{ User = @() }

            Test-MtAnssiAdDcPermission | Should -BeNullOrEmpty
        }

        It 'is skipped with the error when the directory cannot be read' {
            Use-Target
            Mock Search-MtAnssiAdObjectSecurity -ModuleName Maester -MockWith { throw 'Down.' }

            Test-MtAnssiAdDcPermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'Down\.'
        }

        It 'names a right that may be legitimate, and is skipped, with an incomplete list' {
            $privileged = @{ Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }
            Use-Target -Ace (
                Get-StrangerAce -Sid "$script:otherDomain-1105") -Privileged $privileged

            Test-MtAnssiAdDcPermission | Should -BeNullOrEmpty

            Assert-Detail `
                -Skipped "may be legitimate[\s\S]*\| $script:otherDomain-1105 \| GenericAll \|"
        }

        It 'fails for <Name> even with an incomplete list' -ForEach @(
            @{ Name = 'everyone'; Sid = 'S-1-5-11' }
            @{ Name = 'an account of the domain'; Sid = 'S-1-5-21-1-2-3-1500' }
        ) {
            $privileged = @{ Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }
            Use-Target -Ace (Get-StrangerAce -Sid $Sid) -Privileged $privileged

            Test-MtAnssiAdDcPermission | Should -Be $false
        }
    }
}
