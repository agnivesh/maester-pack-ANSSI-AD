BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPermissionFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.030.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdPrivilegedGpoPermission {
        InModuleScope Maester { Test-MtAnssiAdPrivilegedGpoPermission }
    }

    $script:dc = Get-FixtureController -Name 'DC1' -Rid '1001'
    $script:policies = "CN=Policies,CN=System,$script:root"
    $script:site = "CN=Paris,CN=Sites,$script:configuration"

    # The objects with a gPLink: the given GPO of each, and what Link adds to its value.
    function Get-LinkedObject {
        param([hashtable] $Link, [string[]] $Skip, [string[]] $NoLink)
        $linked = @{ $script:root = 'Default'; "OU=Admin,$script:root" = 'Tier0'
            "OU=Domain Controllers,$script:root" = 'Controllers'; $script:site = 'Site' }
        $class = @{ $script:root = 'domainDNS'; $script:site = 'site' }
        foreach ($dn in $linked.Keys) {
            if ($dn -in $Skip) { continue }
            $kind = if ($class[$dn]) { $class[$dn] } else { 'organizationalUnit' }
            $value = "[LDAP://CN=$($linked[$dn]),$script:policies;0]$($Link[$dn])"
            $shown = @{}
            if ($dn -notin $NoLink) { $shown.gPLink = @($value) }
            Get-DirectoryObject -Dn $dn -Class $kind -Attribute $shown
        }
    }

    # The domain root links the default policy, the unit of the administrators Tier0 and the site
    # of the domain controller Site. Unused is linked to nothing.
    function Use-Target {
        param([hashtable[]] $Ace = @(), [hashtable] $Privileged = @{}, [string] $On = 'Tier0',
            [hashtable] $Set = @{}, [hashtable] $Link = @{}, [string[]] $Skip = @(),
            [string[]] $NoLink = @(), [object[]] $Computer = @($script:dc.Computer),
            [object[]] $Controller = @($script:dc.Entry))
        $admin = "CN=alice,OU=Admin,$script:root"
        $given = $Privileged.Clone()
        $given.User = @(Get-FixtureObject -Name 'alice' -Rid '1100' -Extra @{
                DistinguishedName = $admin })
        $given.Computer = $Computer
        $given.Member = @{ 'Domain Admins' = @($admin) }
        if ($Privileged.Member) { $given.Member['Domain Admins'] += 'CN=x,DC=other,DC=com' }
        Use-PermissionAd -Privileged $given -State @{
            DomainControllers = $Controller
        } -Object @(
            Get-LinkedObject -Link $Link -Skip $Skip -NoLink $NoLink
            foreach ($name in 'Default', 'Tier0', 'Controllers', 'Site', 'Unused') {
                if ($name -in $Skip) { continue }
                $item = @{
                    Dn = "CN=$name,$script:policies"; Class = 'container', 'groupPolicyContainer'
                    Attribute = @{ displayName = @("The $name policy") }
                    Ace = @(if ($name -in $On, 'Unused') { $Ace })
                }
                if ($name -eq $On) { foreach ($key in $Set.Keys) { $item[$key] = $Set[$key] } }
                Get-DirectoryObject @item
            })
    }
}

Describe 'Test-MtAnssiAdPrivilegedGpoPermission' {
    BeforeEach { Initialize-PrivilegedTest }

    It 'passes in a child domain, and says that the administrators of the root are left out' {
        Use-ChildState
        Use-Target

        Test-MtAnssiAdPrivilegedGpoPermission | Should -Be $true

        Assert-Detail -Result 'Enterprise Admins of the forest root domain.*not checked here' `
            -Without 'may be'
    }

    It 'does not pass in a child domain when the SID of that group is not known' {
        $script:outsideSid = @{}
        Use-ChildState
        Use-Target

        Test-MtAnssiAdPrivilegedGpoPermission | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'list of privileged accounts may be incomplete' `
            -Without 'may be legitimate'
    }

    It 'in a child domain, <Name>' -ForEach @(
        @{ Name = 'accepts a right of a group that the root makes privileged'; Want = $true
            MemberOf = @{ stranger = @('CN=Enterprise Admins,CN=Users,DC=root,DC=com') }
            Like = 'Enterprise Admins of the forest root domain.*not checked' }
        @{ Name = 'reports it with the limit when nothing shows that membership'; Want = $false
            MemberOf = @{}; Like = 'Enterprise Admins of the forest root domain.*not checked' }
    ) {
        $stranger = Get-FixtureObject -Name 'stranger' -Rid '1500'
        Use-ChildState
        Use-Target -Ace (Get-StrangerAce) -Privileged @{ MemberOf = $MemberOf }
        $script:fixtureState.Groups += $stranger

        Test-MtAnssiAdPrivilegedGpoPermission | Should -Be $Want

        Assert-Detail -Result $Like
    }

    It 'passes with the default descriptor, for the GPOs that apply to privileged accounts' {
        Use-Target

        Test-MtAnssiAdPrivilegedGpoPermission | Should -Be $true

        Assert-Detail -Result 'on the 4 GPOs that apply to privileged accounts' `
            -Severity 'Critical'
    }

    It 'fails for a right on the GPO of <On>, named by display name' -ForEach @(
        @{ On = 'Default' }, @{ On = 'Tier0' }, @{ On = 'Controllers' }, @{ On = 'Site' }
    ) {
        Use-Target -On $On -Ace (Get-StrangerAce)

        Test-MtAnssiAdPrivilegedGpoPermission | Should -Be $false

        $linkedAt = @{ Default = 'DC=contoso,DC=com'; Tier0 = 'OU=Admin'
            Controllers = 'OU=Domain Controllers'
            Site = 'CN=Paris,CN=Sites,CN=Configuration' }[$On]
        $gpo = "CN=$On,CN=Policies,CN=System \\\(The $On policy"
        Assert-Detail -Severity 'Critical' -Result (
            "^\*\*1 non-privileged permission\(s\) found\*\*[\s\S]*$gpo[\s\S]*" +
            [regex]::Escape($linkedAt))
    }

    It 'judges the GPO of a domain controller whose computer object is hidden' {
        $other = Get-FixtureObject -Name 'PC1' -Rid '1200' -Extra @{ PrimaryGroupId = 515 }
        Use-Target -On 'Controllers' -Ace (Get-StrangerAce) -Computer @($other)

        Test-MtAnssiAdPrivilegedGpoPermission | Should -Be $false
    }

    It 'fails for <Name> all the same' -ForEach @(
        @{ Name = 'a GPO of a container that was read beside one that was not'; On = 'Controllers'
            Set = @{ Skip = @('OU=Admin,DC=contoso,DC=com') } }
        @{ Name = 'a GPO that was read when the domain root shows no gPLink'; On = 'Tier0'
            Set = @{ NoLink = @('DC=contoso,DC=com') } }
    ) {
        Use-Target -On $On -Ace (Get-StrangerAce) @Set

        Test-MtAnssiAdPrivilegedGpoPermission | Should -Be $false
    }

    It 'does not call the links of a container unreadable that was not found' {
        Use-Target -Skip 'OU=Domain Controllers,DC=contoso,DC=com'

        Test-MtAnssiAdPrivilegedGpoPermission | Should -BeNullOrEmpty

        Assert-Detail -Skipped '1 containers .* were not read' -Without 'no gPLink'
    }

    It 'passes when only the site, which has no link by default, shows none' {
        Use-Target -NoLink $script:site

        Test-MtAnssiAdPrivilegedGpoPermission | Should -Be $true
    }

    It 'reports creating child objects as critical, since ANSSI gives this finding one level' {
        Use-Target -Ace (Get-StrangerAce -Mask 0x1)

        Test-MtAnssiAdPrivilegedGpoPermission | Should -Be $false

        Assert-Detail -Result '\| CreateChild \| Critical \|'
    }

    It 'accepts applying the policy, and every extended right, which adds nothing more' {
        Use-Target -Ace (Get-StrangerAce -Mask 0x100)

        Test-MtAnssiAdPrivilegedGpoPermission | Should -Be $true
    }

    It 'is skipped when <Name>' -ForEach @(
        @{ Name = 'a linked GPO no longer exists'; Set = @{ Skip = @('Tier0') }
            Like = '1 of 4 GPOs .*CN=Tier0,CN=Policies,CN=System \(Not found' }
        @{ Name = 'a GPO of another domain applies'; Like = '1 GPOs of another domain'
            Set = @{ Link = @{ 'DC=contoso,DC=com' = (
                        '[LDAP://CN={X},CN=Policies,CN=System,DC=other,DC=com;0]') } } }
        @{ Name = 'a site links a GPO of another domain'; Like = '1 GPOs of another domain'
            Set = @{ Link = @{ 'CN=Paris,CN=Sites,CN=Configuration,DC=contoso,DC=com' = (
                        '[LDAP://CN={X},CN=Policies,CN=System,DC=other,DC=com;0]') } } }
        @{ Name = 'the site of a domain controller is not found'; Set = @{
                Skip = @('CN=Paris,CN=Sites,CN=Configuration,DC=contoso,DC=com') }
            Like = 'gPLink of 1 .*CN=Paris' }
        @{ Name = 'a domain controller entry names no account'
            Like = '1 domain controller entries .*CN=DC2'
            Set = @{ Controller = @(
                    @{ ServerReference = 'CN=DC1,OU=Domain Controllers,DC=contoso,DC=com'
                        DistinguishedName = 'CN=NTDS Settings,CN=DC1,CN=Servers,CN=Paris,' +
                        'CN=Sites,CN=Configuration,DC=contoso,DC=com' }
                    @{ ServerReference = ''; DistinguishedName = 'CN=NTDS Settings,CN=DC2' }) } }
        @{ Name = 'a container and a site link one GPO of another domain'
            Like = '(?<!\d)1 GPOs of another domain'
            Set = @{ Link = @{
                    'DC=contoso,DC=com' = (
                        '[LDAP://CN={X},CN=Policies,CN=System,DC=other,DC=com;0]')
                    'CN=Paris,CN=Sites,CN=Configuration,DC=contoso,DC=com' = (
                        '[LDAP://cn={x},CN=Policies,CN=System,DC=other,DC=com;0]') } } }
        @{ Name = 'the name of a domain controller entry shows no site'
            Like = '1 domain controller entries .*CN=DC1,CN=Odd'
            Set = @{ Controller = @(
                    @{ ServerReference = 'CN=DC1,OU=Domain Controllers,DC=contoso,DC=com'
                        DistinguishedName = 'CN=NTDS Settings,CN=DC1,CN=Odd' }) } }
        @{ Name = 'no domain controller was returned'; Set = @{ Controller = @() }
            Like = 'No DomainControllers returned' }
        @{ Name = 'the domain root shows no gPLink, which it has by default'
            Set = @{ NoLink = @('DC=contoso,DC=com') }; Like = 'no gPLink for DC=contoso,DC=com' }
        @{ Name = 'the unit of the domain controllers shows no gPLink'
            Set = @{ NoLink = @('OU=Domain Controllers,DC=contoso,DC=com') }
            Like = 'no gPLink for OU=Domain Controllers,DC=contoso,DC=com' }
        @{ Name = 'the unit of an administrator is not found'
            Set = @{ Skip = @('OU=Admin,DC=contoso,DC=com') }
            Like = '1 containers of privileged accounts were not read.*OU=Admin,DC=contoso,DC=com' }
        @{ Name = 'a gPLink names a GPO with a malformed name'
            Like = 'of 5 GPOs .*not a valid distinguished name'
            Set = @{ Link = @{ 'OU=Admin,DC=contoso,DC=com' = (
                        '[LDAP://CN={+},CN=Policies,CN=System,DC=contoso,DC=com;0]') } } }
        @{ Name = 'a gPLink was not read to its end'; Like = 'gPLink of 1 .*OU=Admin'
            Set = @{ Link = @{ 'OU=Admin,DC=contoso,DC=com' = '[junk]' } } }
        @{ Name = 'the gPLink of a site was not'; Like = 'gPLink of 1 .*CN=Paris'
            Set = @{ Link = @{ 'CN=Paris,CN=Sites,CN=Configuration,DC=contoso,DC=com' = '[j' } } }
        @{ Name = 'the permissions of a GPO are hidden'; Set = @{ Set = @{ NoDescriptor = $true } }
            Like = '1 of 4 GPOs' }
    ) {
        Use-Target @Set

        Test-MtAnssiAdPrivilegedGpoPermission | Should -BeNullOrEmpty

        Assert-Detail -Skipped $Like
    }

    Context 'List Object mode' {
        It 'is skipped when dSHeuristics turns the mode on' {
            Use-Target
            $script:fixtureState.Configuration.DsHeuristics = '001'

            Test-MtAnssiAdPrivilegedGpoPermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'List Object mode is enabled'
            Should -Invoke Get-MtADDomainState -ModuleName Maester -ParameterFilter {
                $Categories -contains 'Configuration' }
        }

        It 'passes without a List Object note when dSHeuristics returned no value' {
            Use-Target
            $script:fixtureState.Configuration.DsHeuristics = $null

            Test-MtAnssiAdPrivilegedGpoPermission | Should -Be $true

            Assert-Detail -Without 'List Object mode'
        }

        It 'fails for a right all the same' {
            Use-Target -Ace (Get-StrangerAce)
            $script:fixtureState.Configuration.DsHeuristics = '001'

            Test-MtAnssiAdPrivilegedGpoPermission | Should -Be $false

            Assert-Detail -Result 'List Object mode is enabled'
        }
    }

    Context 'data that could not be read' {
        It 'is skipped when the privileged accounts cannot be listed' {
            Use-PermissionAd -Privileged @{ User = @() }

            Test-MtAnssiAdPrivilegedGpoPermission | Should -BeNullOrEmpty
        }

        It 'is skipped with the error when the directory cannot be read' {
            Use-Target
            Mock Search-MtAnssiAdObjectSecurity -ModuleName Maester -MockWith { throw 'Down.' }

            Test-MtAnssiAdPrivilegedGpoPermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'Down\.'
        }

        It 'names a right that may be legitimate, and is skipped, with an incomplete list' {
            $privileged = @{ Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }
            Use-Target -Ace (
                Get-StrangerAce -Sid "$script:otherDomain-1105") -Privileged $privileged

            Test-MtAnssiAdPrivilegedGpoPermission | Should -BeNullOrEmpty

            Assert-Detail `
                -Skipped "may be legitimate[\s\S]*\| $script:otherDomain-1105 \| GenericAll \|"
        }

        It 'fails for <Name> even with an incomplete list' -ForEach @(
            @{ Name = 'everyone'; Sid = 'S-1-5-11' }
            @{ Name = 'an account of the domain'; Sid = 'S-1-5-21-1-2-3-1500' }
        ) {
            $privileged = @{ Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }
            Use-Target -Ace (Get-StrangerAce -Sid $Sid) -Privileged $privileged

            Test-MtAnssiAdPrivilegedGpoPermission | Should -Be $false
        }
    }

    It 'speaks once of List Object mode: "<Value>" gives <Want>' -ForEach @(
        @{ Value = '001'; Want = $null; Like = 'List Object mode is enabled' }
        @{ Value = ''; Want = $true; Like = 'No non-privileged principals' }
    ) {
        Use-Target
        $script:fixtureState.Configuration = [PSCustomObject]@{ DsHeuristics = $Value }
        $script:like = $Like

        Test-MtAnssiAdPrivilegedGpoPermission | Should -Be $Want

        Should -Invoke Add-MtTestResultDetail -ModuleName Maester -Times 1 -Exactly `
            -ParameterFilter {
            $text = "$Result$SkippedCustomReason"
            [regex]::Matches($text, $script:like).Count -eq 1 -and
            [regex]::Matches($text, 'contents the identity may not list').Count -eq 1 }
        Should -Invoke Get-MtADDomainState -ModuleName Maester -Times 1 -Exactly `
            -ParameterFilter { $Categories -contains 'Configuration' }
    }
}
