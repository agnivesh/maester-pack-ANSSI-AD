BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPermissionFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.003.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdPkiTemplateSuppliedSubject {
        InModuleScope Maester { Test-MtAnssiAdPkiTemplateSuppliedSubject }
    }

    $script:pks = "CN=Public Key Services,CN=Services,$script:configuration"
    $script:enroll = '0e10c968-78fb-11d2-90d4-00c04f79dc55'

    # A template with its default permissions: Domain Users may enroll in it.
    function Get-Template {
        param([string] $Name, [hashtable[]] $Ace = @(), [hashtable] $Set = @{},
            [hashtable] $Attribute = @{})
        $entry = @{ Type = 5; Flags = 0; Mask = 0x130; Sid = "$script:domainSid-513"
            ObjectType = $script:enroll }
        $item = @{
            Dn = "CN=$Name,CN=Certificate Templates,$script:pks"; Class = 'pKICertificateTemplate'
            Default = 'pKICertificateTemplate'; Ace = @($entry) + $Ace
            Attribute = @{
                'msPKI-Certificate-Name-Flag' = @('0')
                'pKIExtendedKeyUsage'         = @('1.3.6.1.5.5.7.3.2')
            }
        }
        foreach ($key in $Attribute.Keys) { $item.Attribute[$key] = $Attribute[$key] }
        foreach ($key in $Set.Keys) { $item[$key] = $Set[$key] }
        Get-DirectoryObject @item
    }

    function Get-EnrollmentService {
        param([string[]] $Template = @('User'), [hashtable] $Attribute = @{})
        $value = $Attribute.Clone()
        $value['certificateTemplates'] = $Template
        Get-DirectoryObject -Dn "CN=CA1,CN=Enrollment Services,$script:pks" `
            -Class 'pKIEnrollmentService' -Attribute $value
    }

    # A template whose requester names the subject: Domain Users may enroll by default here.
    function Use-Target {
        param([hashtable[]] $Ace = @(), [hashtable] $Privileged = @{}, [hashtable] $Set = @{},
            [hashtable] $Attribute = @{}, [string[]] $Published = @('Web_1'), [switch] $ByUsers,
            [object[]] $More = @())
        $value = @{ 'msPKI-Certificate-Name-Flag' = @('1') }
        foreach ($key in $Attribute.Keys) { $value[$key] = $Attribute[$key] }
        $admin = @{ Type = 5; Flags = 0; Mask = 0x130; Sid = "$script:domainSid-512"
            ObjectType = $script:enroll }
        $item = Get-Template -Name 'Web_1' -Attribute $value -Set (@{
                Ace = @($admin) + $Ace + @(if ($ByUsers) {
                        @{ Type = 5; Flags = 0; Mask = 0x130; Sid = "$script:domainSid-513"
                            ObjectType = $script:enroll } })
            } + $Set)
        $certificate = , [byte[]](0x30, 1, 2)
        Use-PermissionAd -Privileged $Privileged -Object @(
            $item
            $More
            Get-Template -Name 'User'
            Get-EnrollmentService -Template $Published -Attribute @{ cACertificate = $certificate }
            Get-DirectoryObject -Dn "CN=NTAuthCertificates,$script:pks" `
                -Class 'certificationAuthority' -Attribute @{ cACertificate = $certificate })
    }
}

Describe 'Test-MtAnssiAdPkiTemplateSuppliedSubject' {
    BeforeEach { Initialize-PrivilegedTest }

    It 'passes in a child domain, although the administrators of the root are not collected' {
        Use-ChildState
        Use-Target

        Test-MtAnssiAdPkiTemplateSuppliedSubject | Should -Be $true

        Assert-Detail -Without 'may be incomplete'
    }

    It 'passes when only administrators may enroll in such a template' {
        Use-Target

        Test-MtAnssiAdPkiTemplateSuppliedSubject | Should -Be $true

        Assert-Detail -Result '1 certificate templates that let the requester name' `
            -Severity 'Critical'
    }

    It 'fails when ordinary accounts may enroll, and says that a CA for logon publishes it' {
        Use-Target -ByUsers

        Test-MtAnssiAdPkiTemplateSuppliedSubject | Should -Be $false

        Assert-Detail -Result 'works today: Web\\_1[\s\S]*\| Enroll \| Critical \|' `
            -Severity 'Critical' -Without 'manager approval'
    }

    It 'fails for Domain Users although a privileged group holds them' {
        Use-Target -ByUsers -Privileged @{
            Group  = @(Get-FixtureGroup) + @(Get-FixtureObject -Name 'Domain Users' -Rid '513')
            Member = @{ 'Domain Admins' = @('alice'); 'Print Operators' = @('Domain Users') }
        }

        Test-MtAnssiAdPkiTemplateSuppliedSubject | Should -Be $false
    }

    It '<Verdict> in a child domain for an account <Name>' -ForEach @(
        @{ Verdict = 'passes'; Name = 'in Enterprise Admins of the root'; Expected = $true
            MemberOf = @{ bob = @('CN=Enterprise Admins,CN=Users,DC=root,DC=com') } }
        @{ Verdict = 'fails'; Name = 'that shows no group'; Expected = $false; MemberOf = @{} }
        @{ Verdict = 'fails'; Name = 'whose groups cannot be read'; Expected = $false
            MemberOf = @{}; Down = $true }
    ) {
        Use-ChildState
        $other = Get-Template -Name 'Vpn' -Set @{
            Ace = @(Get-StrangerAce -Sid "$script:domainSid-1102") } -Attribute @{
            'msPKI-Certificate-Name-Flag' = @('1') }
        $privileged = @{ MemberOf = $MemberOf; User = @(
                (Get-FixtureObject -Name 'alice' -Rid '1100'),
                (Get-FixtureObject -Name 'bob' -Rid '1102')) }
        Use-Target -More $other -Privileged $privileged
        if ($Down) {
            Mock Search-MtAnssiAdDnReference -ModuleName Maester -ParameterFilter {
                $Attribute -eq 'memberOf' } -MockWith { throw 'Down.' }
        }

        Test-MtAnssiAdPkiTemplateSuppliedSubject | Should -Be $Expected

        if (-not $Expected) { Assert-Detail -Result '\| bob \|' }
        if ($Down) {
            Assert-Detail -Result 'Down\\?\..*administrator through a group of the forest'
        }
    }

    It 'fails too for a template that needs an approval, and says so' {
        Use-Target -ByUsers -Attribute @{ 'msPKI-Enrollment-Flag' = @('2') } -Published 'User'

        Test-MtAnssiAdPkiTemplateSuppliedSubject | Should -Be $false

        Assert-Detail -Result 'manager approval.*Web\\_1' -Without 'works today'
    }

    It 'says of a published template that needs an approval only that' {
        Use-Target -ByUsers -Attribute @{ 'msPKI-Enrollment-Flag' = @('2') }

        Test-MtAnssiAdPkiTemplateSuppliedSubject | Should -Be $false

        Assert-Detail -Result 'manager approval.*Web\\_1' -Without 'works today'
    }

    It 'says both when one template needs an approval and another does not' {
        $other = Get-Template -Name 'Vpn' -Set @{ Ace = @(Get-StrangerAce) } -Attribute @{
            'msPKI-Certificate-Name-Flag' = @('1'); 'msPKI-Enrollment-Flag' = @('2') }
        Use-Target -ByUsers -Published 'Web_1', 'Vpn' -More $other

        Test-MtAnssiAdPkiTemplateSuppliedSubject | Should -Be $false

        Assert-Detail -Result (
            'without an approval, so the attack works today: Web\\_1\.\s+' +
            'Requests for these templates need manager approval.*: Vpn\.')
    }

    It 'names in its notes only templates with a finding, not with a right in doubt' {
        $privileged = @{ Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }
        $other = Get-Template -Name 'Vpn' -Set @{
            Ace = @(Get-StrangerAce -Sid "$script:otherDomain-1105") } -Attribute @{
            'msPKI-Certificate-Name-Flag' = @('1'); 'msPKI-Enrollment-Flag' = @('2') }
        Use-Target -ByUsers -Privileged $privileged -Published 'Vpn' -More $other

        Test-MtAnssiAdPkiTemplateSuppliedSubject | Should -Be $false

        Assert-Detail -Result 'may be legitimate[\s\S]*CN=Vpn' `
            -Without 'works today|manager approval'
    }

    It 'accepts a template that <Name>' -ForEach @(
        @{ Name = 'builds the subject from the directory'
            Attribute = @{ 'msPKI-Certificate-Name-Flag' = @('0') } }
        @{ Name = 'is not for logon'
            Attribute = @{ 'pKIExtendedKeyUsage' = @('1.3.6.1.5.5.7.3.1') } }
    ) {
        Use-Target -ByUsers -Attribute $Attribute

        Test-MtAnssiAdPkiTemplateSuppliedSubject | Should -Be $true

        Assert-Detail -Result '0 certificate templates that let the requester name'
    }

    It 'is skipped when <Name>' -ForEach @(
        @{ Name = 'the name flags of a template are hidden'; Like = 'name flags were not returned'
            Set = @{ Attribute = @{ 'msPKI-Certificate-Name-Flag' = @() } } }
        @{ Name = 'its permissions are hidden'; Set = @{ Set = @{ NoDescriptor = $true } }
            Like = 'descriptor was not returned' }
        @{ Name = 'a CA publishes a template that was not found'
            Set = @{ Published = @('Gone_1') }; Like = 'Gone\\_1 \(A CA publishes it' }
    ) {
        Use-Target @Set

        Test-MtAnssiAdPkiTemplateSuppliedSubject | Should -BeNullOrEmpty

        Assert-Detail -Skipped $Like
    }

    It 'judges the templates when the CA certificates cannot be read: <ByUsers>' -ForEach @(
        @{ ByUsers = $true }, @{ ByUsers = $false }
    ) {
        Use-Target -ByUsers:$ByUsers
        Mock Search-MtAnssiAdCaCertificate -ModuleName Maester -MockWith { throw 'Down.' }

        Test-MtAnssiAdPkiTemplateSuppliedSubject | Should -Be (-not $ByUsers)

        Assert-Detail -Result 'certificates of the CAs .*Down\.' -Without 'works today'
    }

    Context 'List Object mode' {
        It 'is skipped when dSHeuristics turns the mode on' {
            Use-Target
            $script:fixtureState.Configuration.DsHeuristics = '001'

            Test-MtAnssiAdPkiTemplateSuppliedSubject | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'List Object mode is enabled'
            Should -Invoke Get-MtADDomainState -ModuleName Maester -ParameterFilter {
                $Categories -contains 'Configuration' }
        }

        It 'passes without a List Object note when dSHeuristics returned no value' {
            Use-Target
            $script:fixtureState.Configuration.DsHeuristics = $null

            Test-MtAnssiAdPkiTemplateSuppliedSubject | Should -Be $true

            Assert-Detail -Without 'List Object mode'
        }

        It 'fails for a right all the same' {
            Use-Target -Ace (Get-StrangerAce)
            $script:fixtureState.Configuration.DsHeuristics = '001'

            Test-MtAnssiAdPkiTemplateSuppliedSubject | Should -Be $false

            Assert-Detail -Result 'List Object mode is enabled'
        }
    }

    Context 'data that could not be read' {
        It 'is skipped when the privileged accounts cannot be listed' {
            Use-PermissionAd -Privileged @{ User = @() }

            Test-MtAnssiAdPkiTemplateSuppliedSubject | Should -BeNullOrEmpty
        }

        It 'is skipped with the error when the directory cannot be read' {
            Use-Target
            Mock Search-MtAnssiAdObjectSecurity -ModuleName Maester -MockWith { throw 'Down.' }

            Test-MtAnssiAdPkiTemplateSuppliedSubject | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'Down\.'
        }

        It 'names a right that may be legitimate, and is skipped, with an incomplete list' {
            $privileged = @{ Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }
            Use-Target -Ace (
                Get-StrangerAce -Sid "$script:otherDomain-1105") -Privileged $privileged

            Test-MtAnssiAdPkiTemplateSuppliedSubject | Should -BeNullOrEmpty

            Assert-Detail `
                -Skipped "may be legitimate[\s\S]*\| $script:otherDomain-1105 \| GenericAll \|"
        }

        It 'fails for <Name> even with an incomplete list' -ForEach @(
            @{ Name = 'everyone'; Sid = 'S-1-5-11' }
            @{ Name = 'an account of the domain'; Sid = 'S-1-5-21-1-2-3-1500' }
        ) {
            $privileged = @{ Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }
            Use-Target -Ace (Get-StrangerAce -Sid $Sid) -Privileged $privileged

            Test-MtAnssiAdPkiTemplateSuppliedSubject | Should -Be $false
        }
    }
}
