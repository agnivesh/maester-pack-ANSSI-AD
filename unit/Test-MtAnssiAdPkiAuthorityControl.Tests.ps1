BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPermissionFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.001.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdPkiAuthorityControl {
        InModuleScope Maester { Test-MtAnssiAdPkiAuthorityControl }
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

    # The containers and objects of an enterprise CA after its installation: the host of the CA
    # has full control of the objects of the CA, and Cert Publishers of those of its domain.
    function Use-Target {
        param([hashtable[]] $Ace = @(), [hashtable] $Privileged = @{}, [string] $On = 'CN=AIA',
            [hashtable] $Set = @{}, [string] $HostName = 'ca1.contoso.com',
            [string] $HostSid = "$script:domainSid-1300", [hashtable] $State = @{},
            [string] $RootSid = $script:rootSid, [string] $CaName = 'CA1')
        $given = $Privileged.Clone()
        $given.Computer = @(Get-FixtureObject -Name 'CA1' -Rid '1300' -Extra @{
                DnsHostName = 'ca1.contoso.com'; SamAccountName = 'CA1$'; PrimaryGroupId = 515 })
        $full = @{ Type = 0; Flags = 0; Mask = 0xF01FF }
        $pub = @($full + @{ Sid = "$RootSid-517" })
        $own = @(($full + @{ Sid = $HostSid }), ($full + @{ Sid = "$RootSid-517" }))
        $certificate = @{ cACertificate = , [byte[]](0x30, 1, 2) }
        $service = $certificate + @{ dNSHostName = @($HostName) }
        $items = [ordered]@{
            'CN=NTAuthCertificates' = @('certificationAuthority', @(), $certificate)
            'CN=AIA'                = @('container', $pub, @{})
            'CN=CDP'                = @('container', $pub, @{})
            "CN=$CaName,CN=AIA"     = @('certificationAuthority', $own, $certificate)
            'CN=Certification Authorities' = @('container', @(), @{})
            "CN=$CaName,CN=Certification Authorities" = @(
                'certificationAuthority', $pub, $certificate)
            'CN=CA1,CN=CDP'         = @('container', $pub, @{})
            "CN=$CaName,CN=CA1,CN=CDP" = @('cRLDistributionPoint', $own, @{})
            "CN=$CaName,CN=Enrollment Services" = @(
                'pKIEnrollmentService', @($full + @{ Sid = $HostSid }), $service)
        }
        Use-PermissionAd -Privileged $given -State $State -Object @(
            Get-Template -Name 'Any' -Ace (Get-StrangerAce)
            foreach ($name in $items.Keys) {
                $class, $entry, $value = $items[$name]
                $item = @{
                    Dn = "$name,$script:pks"; Class = $class; Default = $class
                    Ace = @($entry) + @(if ($name -eq $On) { $Ace }); Attribute = $value
                    RootSid = $RootSid
                }
                if ($name -eq $On) { foreach ($key in $Set.Keys) { $item[$key] = $Set[$key] } }
                Get-DirectoryObject @item
            })
    }
}

Describe 'Test-MtAnssiAdPkiAuthorityControl' {
    BeforeEach { Initialize-PrivilegedTest }

    It 'passes in a child domain, although the administrators of the root are not collected' {
        Use-ChildState
        Use-Target

        Test-MtAnssiAdPkiAuthorityControl | Should -Be $true

        Assert-Detail -Without 'may be incomplete'
    }

    It '<Verdict> in a child domain for an account <Name>' -ForEach @(
        @{ Verdict = 'passes'; Name = 'in Enterprise Admins of the root'; Expected = $true
            MemberOf = @{ bob = @('CN=Enterprise Admins,CN=Users,DC=root,DC=com') } }
        @{ Verdict = 'fails'; Name = 'that shows no group'; Expected = $false; MemberOf = @{} }
        @{ Verdict = 'fails'; Name = 'whose groups cannot be read'; Expected = $false
            MemberOf = @{}; Down = $true }
    ) {
        Use-ChildState
        $privileged = @{ MemberOf = $MemberOf; User = @(
                (Get-FixtureObject -Name 'alice' -Rid '1100'),
                (Get-FixtureObject -Name 'bob' -Rid '1102')) }
        Use-Target -Ace (Get-StrangerAce -Sid "$script:domainSid-1102") -Privileged $privileged
        if ($Down) {
            Mock Search-MtAnssiAdDnReference -ModuleName Maester -ParameterFilter {
                $Attribute -eq 'memberOf' } -MockWith { throw 'Down.' }
        }

        Test-MtAnssiAdPkiAuthorityControl | Should -Be $Expected

        if (-not $Expected) { Assert-Detail -Result '\| bob \| GenericAll \|' }
        if ($Down) {
            Assert-Detail -Result 'Down\\?\..*administrator through a group of the forest'
        }
    }

    It 'passes with the rights of an enterprise CA on its own objects, templates left aside' {
        Use-Target

        Test-MtAnssiAdPkiAuthorityControl | Should -Be $true

        Assert-Detail -Result 'on the 9 certificate containers and CA objects' `
            -Severity 'Critical'
    }

    It 'fails for <Right> on <On> held by an account that is not privileged' -ForEach @(
        @{ On = 'CN=AIA'; Right = 'CreateChild'; Ace = @{ Mask = 0x1 } }
        @{ On = 'CN=NTAuthCertificates'; Right = 'WriteCaCertificate'
            Ace = @{ Mask = 0x20; ObjectType = 'bf967932-0de6-11d0-a285-00aa003049e2' } }
        @{ On = 'CN=CA1,CN=Enrollment Services'; Right = 'GenericAll'; Ace = @{ Mask = 0xF01FF } }
        @{ On = 'CN=CA1,CN=Enrollment Services'; Right = 'WriteCertificateTemplates'
            Ace = @{ Mask = 0x20; ObjectType = '2a39c5b1-8960-11d1-aebc-0000f80367c1' } }
    ) {
        Use-Target -On $On -Ace (Get-StrangerAce @Ace)

        Test-MtAnssiAdPkiAuthorityControl | Should -Be $false

        Assert-Detail -Result "\| $Right \| Critical \|" -Severity 'Critical'
    }

    It 'fails for the host of a CA on the store that all CAs share' {
        Use-Target -On 'CN=NTAuthCertificates' -Ace (
            Get-StrangerAce -Sid "$script:domainSid-1300")

        Test-MtAnssiAdPkiAuthorityControl | Should -Be $false
    }

    It 'does not count WriteCertificateTemplates on an object that is not an enrollment service' {
        Use-Target -On 'CN=AIA' -Ace (Get-StrangerAce -Mask 0x20 `
                -ObjectType '2a39c5b1-8960-11d1-aebc-0000f80367c1')

        Test-MtAnssiAdPkiAuthorityControl | Should -Be $true
    }

    It 'fails when Cert Publishers holds rights on <Name>' -ForEach @(
        @{ Name = 'CN=NTAuthCertificates'; Dn = 'CN=NTAuthCertificates' }
        @{ Name = 'CN=Certification Authorities'; Dn = 'CN=Certification Authorities' }
    ) {
        Use-PermissionAd -Object @(
            Get-DirectoryObject -Dn "$Dn,$script:pks" -Class 'container' `
                -Default 'container' -Ace (Get-StrangerAce -Sid "$script:domainSid-517")
        )

        Test-MtAnssiAdPkiAuthorityControl | Should -Be $false

        Assert-Detail -Result "\| $script:domainSid-517 \| GenericAll \| Critical \|" `
            -Severity 'Critical'
    }

    It 'fails for an ordinary account on the object of a root CA' {
        Use-Target -On 'CN=CA1,CN=Certification Authorities' -Ace (Get-StrangerAce)

        Test-MtAnssiAdPkiAuthorityControl | Should -Be $false

        Assert-Detail -Result ('^\*\*1 non-privileged permission\(s\) found\*\*' +
            '[\s\S]*CN=CA1,CN=Certification Authorities')
    }

    It 'fails when Cert Publishers of the forest root holds rights on CN=NTAuthCertificates' {
        $trust = [PSCustomObject]@{
            TrustPartner = 'root.com'; TrustAttributes = 0x20; Sid = $script:otherDomain }
        Use-Target -RootSid $script:otherDomain -State @{ Trusts = @($trust) } `
            -On 'CN=NTAuthCertificates' -Ace (Get-StrangerAce -Sid "$script:otherDomain-517")
        $script:fixtureState.Domain.Forest = 'root.com'

        Test-MtAnssiAdPkiAuthorityControl | Should -Be $false
    }

    It 'fails when Cert Publishers holds WriteCertificateTemplates on an enrollment service' {
        Use-Target -On 'CN=CA1,CN=Enrollment Services' -Ace (
            Get-StrangerAce -Sid "$script:domainSid-517" -Mask 0x20 `
                -ObjectType '2a39c5b1-8960-11d1-aebc-0000f80367c1')

        Test-MtAnssiAdPkiAuthorityControl | Should -Be $false

        Assert-Detail -Severity 'Critical' -Result (
            "\| $script:domainSid-517 \| WriteCertificateTemplates \| Critical \|")
    }

    It 'is skipped for the host of a CA in another domain, and names it, escaped' {
        Use-Target -HostName 'ca_9.other.com' -HostSid "$script:otherDomain-1300"

        Test-MtAnssiAdPkiAuthorityControl | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'The host ca\\_9\.other\.com of the CA CA1 was not accepted'
        Assert-Detail -Skipped "\| $script:otherDomain-1300 \| GenericAll \|"
    }

    It 'fails for Domain Users of another domain beside such a host' {
        Use-Target -HostName 'ca9.other.com' -Ace (
            Get-StrangerAce -Sid "$script:otherDomain-513")

        Test-MtAnssiAdPkiAuthorityControl | Should -Be $false

        Assert-Detail -Result "\| $script:otherDomain-513 \| GenericAll \| Critical \|"
    }

    It 'escapes the name of the CA of such a host' {
        Use-Target -HostName 'ca9.other.com' -CaName 'CA_1'

        Test-MtAnssiAdPkiAuthorityControl | Should -Be $false

        Assert-Detail -Result 'of the CA CA\\_1 was not accepted'
    }

    It 'fails for an account of another domain on the store that all CAs share' {
        Use-Target -HostName 'ca9.other.com' -HostSid "$script:otherDomain-1300" `
            -On 'CN=NTAuthCertificates' -Ace (Get-StrangerAce -Sid "$script:otherDomain-1300")

        Test-MtAnssiAdPkiAuthorityControl | Should -Be $false

        Assert-Detail -Result (
            '^\*\*1 non-privileged permission\(s\) found\*\*[\s\S]*CN=NTAuthCertificates')
    }

    It 'fails for an account of the scanned domain beside such a host' {
        Use-Target -HostName 'ca_9.other.com' -HostSid "$script:otherDomain-1300" `
            -Ace (Get-StrangerAce)

        Test-MtAnssiAdPkiAuthorityControl | Should -Be $false

        Assert-Detail -Result 'may be legitimate'
    }

    It 'trusts Cert Publishers of the forest root in a child domain' {
        $trust = [PSCustomObject]@{
            TrustPartner = 'root.com'; TrustAttributes = 0x20; Sid = $script:otherDomain }
        Use-Target -RootSid $script:otherDomain -State @{ Trusts = @($trust) }
        $script:fixtureState.Domain.Forest = 'root.com'

        Test-MtAnssiAdPkiAuthorityControl | Should -Be $true
    }

    It 'is skipped when <Name>' -ForEach @(
        @{ Name = 'an object hides its class'; Set = @{ Set = @{ Class = $null } } }
        @{ Name = 'the permissions of an object are hidden'; Set = @{ Set = @{
                    NoDescriptor = $true } } }
    ) {
        Use-Target @Set

        Test-MtAnssiAdPkiAuthorityControl | Should -BeNullOrEmpty

        Assert-Detail -Skipped '1 of 9 certificate containers'
    }

    It 'is skipped when the PKI containers are not found' {
        Use-PermissionAd

        Test-MtAnssiAdPkiAuthorityControl | Should -BeNullOrEmpty
    }

    Context 'CA certificates that could not be read' {
        BeforeEach {
            Mock Search-MtAnssiAdCaCertificate -ModuleName Maester -MockWith { throw 'Down.' }
        }

        It 'is skipped, and doubts the rights of the host on the objects of its CA' {
            Use-Target

            Test-MtAnssiAdPkiAuthorityControl | Should -BeNullOrEmpty

            Assert-Detail -Without 'shares no certificate' -Skipped (
                'certificates of the CAs .*Down\.[\s\S]*\| CA1\$ \| GenericAll \| Critical \|')
        }

        It 'fails for a right of <Who> on <On>' -ForEach @(
            @{ Who = 'the host'; Sid = 'S-1-5-21-1-2-3-1300'; On = 'CN=NTAuthCertificates' }
            @{ Who = 'the host'; Sid = 'S-1-5-21-1-2-3-1300'; On = 'CN=AIA' }
            @{ Who = 'the host'; Sid = 'S-1-5-21-1-2-3-1300'; On = 'CN=CDP' }
            @{ Who = 'another computer'; Sid = 'S-1-5-21-1-2-3-1301'; On = 'CN=CA1,CN=AIA' }
            @{ Who = 'another domain'; Sid = 'S-1-5-21-7-8-9-1300'; On = 'CN=CA1,CN=AIA' }
        ) {
            Use-Target -On $On -Ace (Get-StrangerAce -Sid $Sid)
            $script:fixtureState.Computers += Get-FixtureObject -Name 'PC1' -Rid '1301' -Extra @{
                DnsHostName = 'pc1.contoso.com'; PrimaryGroupId = 515 }

            Test-MtAnssiAdPkiAuthorityControl | Should -Be $false

            Assert-Detail -Result '^\*\*1 non-privileged permission\(s\) found\*\*'
        }

        It 'fails for an account of the domain all the same' {
            Use-Target -Ace (Get-StrangerAce)

            Test-MtAnssiAdPkiAuthorityControl | Should -Be $false

            Assert-Detail -Result '^\*\*1 non-privileged permission\(s\) found\*\*'
        }
    }

    Context 'List Object mode' {
        It 'is skipped when dSHeuristics turns the mode on' {
            Use-Target
            $script:fixtureState.Configuration.DsHeuristics = '001'

            Test-MtAnssiAdPkiAuthorityControl | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'List Object mode is enabled'
            Should -Invoke Get-MtADDomainState -ModuleName Maester -ParameterFilter {
                $Categories -contains 'Configuration' }
        }

        It 'passes without a List Object note when dSHeuristics returned no value' {
            Use-Target
            $script:fixtureState.Configuration.DsHeuristics = $null

            Test-MtAnssiAdPkiAuthorityControl | Should -Be $true

            Assert-Detail -Without 'List Object mode'
        }

        It 'fails for a right all the same' {
            Use-Target -Ace (Get-StrangerAce)
            $script:fixtureState.Configuration.DsHeuristics = '001'

            Test-MtAnssiAdPkiAuthorityControl | Should -Be $false

            Assert-Detail -Result 'List Object mode is enabled'
        }
    }

    Context 'data that could not be read' {
        It 'is skipped when the privileged accounts cannot be listed' {
            Use-PermissionAd -Privileged @{ User = @() }

            Test-MtAnssiAdPkiAuthorityControl | Should -BeNullOrEmpty
        }

        It 'is skipped with the error when the directory cannot be read' {
            Use-Target
            Mock Search-MtAnssiAdObjectSecurity -ModuleName Maester -MockWith { throw 'Down.' }

            Test-MtAnssiAdPkiAuthorityControl | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'Down\.'
        }

        It 'names a right that may be legitimate, and is skipped, with an incomplete list' {
            $privileged = @{ Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }
            Use-Target -Ace (
                Get-StrangerAce -Sid "$script:otherDomain-1105") -Privileged $privileged

            Test-MtAnssiAdPkiAuthorityControl | Should -BeNullOrEmpty

            Assert-Detail `
                -Skipped "may be legitimate[\s\S]*\| $script:otherDomain-1105 \| GenericAll \|"
        }

        It 'fails for <Name> even with an incomplete list' -ForEach @(
            @{ Name = 'everyone'; Sid = 'S-1-5-11' }
            @{ Name = 'an account of the domain'; Sid = 'S-1-5-21-1-2-3-1500' }
        ) {
            $privileged = @{ Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }
            Use-Target -Ace (Get-StrangerAce -Sid $Sid) -Privileged $privileged

            Test-MtAnssiAdPkiAuthorityControl | Should -Be $false
        }
    }
}
