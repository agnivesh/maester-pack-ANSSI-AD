BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPermissionFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.002.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdPkiTemplatePermission {
        InModuleScope Maester { Test-MtAnssiAdPkiTemplatePermission }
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
        param([string[]] $Template = @('User'), [hashtable] $Attribute = @{},
            [string[]] $Class = @('pKIEnrollmentService'))
        $value = $Attribute.Clone()
        $value['certificateTemplates'] = $Template
        Get-DirectoryObject -Dn "CN=CA1,CN=Enrollment Services,$script:pks" `
            -Class $Class -Default 'pKIEnrollmentService' `
            -Attribute $value
    }

    function Use-Target {
        param([hashtable[]] $Ace = @(), [hashtable] $Privileged = @{}, [hashtable] $Set = @{},
            [string[]] $Published = @('User'), [switch] $NoTemplate, [hashtable] $Service = @{})
        Use-PermissionAd -Privileged $Privileged -Object @(
            Get-DirectoryObject -Dn "CN=Certificate Templates,$script:pks" -Class 'container'
            if (-not $NoTemplate) {
                Get-Template -Name 'User' -Ace $Ace -Set $Set
                Get-Template -Name 'Web'
            }
            Get-EnrollmentService -Template $Published @Service)
    }
}

Describe 'Test-MtAnssiAdPkiTemplatePermission' {
    BeforeEach { Initialize-PrivilegedTest }

    It 'passes in a child domain, although the administrators of the root are not collected' {
        Use-ChildState
        Use-Target

        Test-MtAnssiAdPkiTemplatePermission | Should -Be $true

        Assert-Detail -Without 'may be incomplete'
    }

    It 'passes with the default permissions, which let ordinary accounts enroll' {
        Use-Target

        Test-MtAnssiAdPkiTemplatePermission | Should -Be $true

        Assert-Detail -Result 'on the 2 certificate templates' -Severity 'Critical'
    }

    It 'fails with <Level> for <Right> on a template, published: <Published>' -ForEach @(
        @{ Right = 'GenericAll'; Ace = @{ Mask = 0xF01FF }; Published = 'User'; Level = 'Critical' }
        @{ Right = 'GenericAll'; Ace = @{ Mask = 0xF01FF }; Published = 'Web'; Level = 'High' }
        @{ Right = 'WriteTemplateProperty'; Published = 'User'; Level = 'Critical'
            Ace = @{ Mask = 0x20; ObjectType = 'ea1dddc4-60ff-416e-8cc0-17cee534bce7' } }
    ) {
        Use-Target -Ace (Get-StrangerAce @Ace) -Published $Published

        Test-MtAnssiAdPkiTemplatePermission | Should -Be $false

        $expected = "\| $Right \| $Level \|"
        if ($Published -eq 'User') { $expected = "\| $Right \| $Level \| [^|]*\| CA1 \|" }
        Assert-Detail -Result $expected -Severity $Level
    }

    It 'takes a template as published by a CA object that hides its class' {
        Use-Target -Ace (Get-StrangerAce) -Service @{ Class = @() }

        Test-MtAnssiAdPkiTemplatePermission | Should -Be $false

        Assert-Detail -Result '\| GenericAll \| Critical \|'
    }

    It 'leaves the right to enroll to ANSSI-AD-003' {
        Use-Target -Ace (Get-StrangerAce -Mask 0x100)

        Test-MtAnssiAdPkiTemplatePermission | Should -Be $true
    }

    It 'passes when the forest has no template' {
        Use-Target -NoTemplate -Published @()

        Test-MtAnssiAdPkiTemplatePermission | Should -Be $true
    }

    It 'is skipped when <Name>' -ForEach @(
        @{ Name = 'a template hides its class'; Set = @{ Set = @{ Class = $null } }
            Like = '1 of 2 certificate templates' }
        @{ Name = 'the permissions of a template are hidden'; Like = '1 of 2 certificate templates'
            Set = @{ Set = @{ NoDescriptor = $true } } }
        @{ Name = 'a CA publishes a template that was not found'; Like = 'not found: Gone\\_1'
            Set = @{ Published = @('User', 'Gone_1') } }
    ) {
        Use-Target @Set

        Test-MtAnssiAdPkiTemplatePermission | Should -BeNullOrEmpty

        Assert-Detail -Skipped $Like
    }

    It 'is skipped when a published template exists only <Where>' -ForEach @(
        @{ Where = 'elsewhere'; Parent = 'CN=Other' }
        @{ Where = 'in a container below the templates'
            Parent = 'CN=Sub,CN=Certificate Templates' }
    ) {
        Use-Target -Published @('User', 'Gone')
        $script:directory += Get-DirectoryObject -Dn "CN=Gone,$Parent,$script:pks" `
            -Class 'pKICertificateTemplate' -Default 'pKICertificateTemplate'

        Test-MtAnssiAdPkiTemplatePermission | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'not found: Gone'
    }

    It 'is skipped when the PKI containers are not found' {
        Use-PermissionAd

        Test-MtAnssiAdPkiTemplatePermission | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'Not found by the identity that read'
    }

    Context 'List Object mode' {
        It 'is skipped when dSHeuristics turns the mode on' {
            Use-Target
            $script:fixtureState.Configuration.DsHeuristics = '001'

            Test-MtAnssiAdPkiTemplatePermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'List Object mode is enabled'
            Should -Invoke Get-MtADDomainState -ModuleName Maester -ParameterFilter {
                $Categories -contains 'Configuration' }
        }

        It 'passes without a List Object note when dSHeuristics returned no value' {
            Use-Target
            $script:fixtureState.Configuration.DsHeuristics = $null

            Test-MtAnssiAdPkiTemplatePermission | Should -Be $true

            Assert-Detail -Without 'List Object mode'
        }

        It 'names the templates that were not found beside it' {
            Use-Target -Published @('User', 'Gone')
            $script:fixtureState.Configuration.DsHeuristics = '001'

            Test-MtAnssiAdPkiTemplatePermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'List Object mode is enabled.*not found: Gone'
        }

        It 'fails for a right all the same' {
            Use-Target -Ace (Get-StrangerAce)
            $script:fixtureState.Configuration.DsHeuristics = '001'

            Test-MtAnssiAdPkiTemplatePermission | Should -Be $false

            Assert-Detail -Result 'List Object mode is enabled'
        }
    }

    Context 'data that could not be read' {
        It 'is skipped when the privileged accounts cannot be listed' {
            Use-PermissionAd -Privileged @{ User = @() }

            Test-MtAnssiAdPkiTemplatePermission | Should -BeNullOrEmpty
        }

        It 'is skipped with the error when the directory cannot be read' {
            Use-Target
            Mock Search-MtAnssiAdObjectSecurity -ModuleName Maester -MockWith { throw 'Down.' }

            Test-MtAnssiAdPkiTemplatePermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'Down\.'
        }

        It 'names a right that may be legitimate, and is skipped, with an incomplete list' {
            $privileged = @{ Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }
            Use-Target -Ace (
                Get-StrangerAce -Sid "$script:otherDomain-1105") -Privileged $privileged

            Test-MtAnssiAdPkiTemplatePermission | Should -BeNullOrEmpty

            Assert-Detail `
                -Skipped "may be legitimate[\s\S]*\| $script:otherDomain-1105 \| GenericAll \|"
        }

        It 'fails for <Name> even with an incomplete list' -ForEach @(
            @{ Name = 'everyone'; Sid = 'S-1-5-11' }
            @{ Name = 'an account of the domain'; Sid = 'S-1-5-21-1-2-3-1500' }
        ) {
            $privileged = @{ Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }
            Use-Target -Ace (Get-StrangerAce -Sid $Sid) -Privileged $privileged

            Test-MtAnssiAdPkiTemplatePermission | Should -Be $false
        }
    }
}
