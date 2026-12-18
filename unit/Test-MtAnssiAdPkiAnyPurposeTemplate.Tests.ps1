BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPermissionFixture.ps1"
    . "$PSScriptRoot/Initialize-AnssiAddedTemplateFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.104.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdPkiAnyPurposeTemplate {
        InModuleScope Maester { Test-MtAnssiAdPkiAnyPurposeTemplate }
    }
}

Describe 'Test-MtAnssiAdPkiAnyPurposeTemplate' {
    BeforeEach { Initialize-PrivilegedTest }

    It 'passes when only administrators may enroll in a template without usage' {
        Use-AddedTarget

        Test-MtAnssiAdPkiAnyPurposeTemplate | Should -Be $true

        Assert-Detail -Result '1 published certificate templates that give a certificate' `
            -Severity 'High'
    }

    # SubCA, CA and CrossCA have no usage but let the requester name the certificate (MS-CRTD):
    # 003 judges them, as they cannot be enrolled in by ordinary accounts, they pass there too.
    It 'passes with the templates that Windows installs' {
        Use-DefaultForest

        Test-MtAnssiAdPkiAnyPurposeTemplate | Should -Be $true

        Assert-Detail -Result 'the 0 published certificate templates' `
            -Without 'published by no CA'
    }

    It 'is skipped, and says why, when the container of the CAs <Name>' -ForEach @(
        @{ Name = 'was not returned'; Switch = @{ NoCaContainer = $true } }
        @{ Name = 'hides its class'; Switch = @{ HideCaContainer = $true } }
    ) {
        Use-AddedTarget -NoCa -ByUsers @Switch

        Test-MtAnssiAdPkiAnyPurposeTemplate | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'list of CAs could not be read' `
            -Without 'templates of a CA may be missing'
    }

    It 'says that a CA hidden by a deny on List Contents cannot be noticed' {
        Use-AddedTarget -NoCa

        Test-MtAnssiAdPkiAnyPurposeTemplate | Should -Be $true

        Assert-Detail -Result 'deny on List Contents cannot be noticed'
    }

    It 'is <Verdict> for a template that was not read and that <Name>' -ForEach @(
        @{ Verdict = 'passed'; Name = 'no CA publishes'; Published = @('User')
            Expected = $true; Like = '1 templates that were not read are published by no CA' }
        @{ Verdict = 'skipped'; Name = 'a CA publishes'; Published = @('Target_1')
            Expected = $null; Like = 'descriptor was not returned' }
        @{ Verdict = 'skipped'; Name = 'a CA publishes, named in other case'
            Published = @('TARGET_1'); Expected = $null; Like = 'descriptor was not returned' }
    ) {
        Use-AddedTarget -Published $Published -Set @{ NoDescriptor = $true }

        Test-MtAnssiAdPkiAnyPurposeTemplate | Should -Be $Expected

        if ($Expected) { Assert-Detail -Result $Like } else { Assert-Detail -Skipped $Like }
    }

    It 'is skipped for an unread template that no CA publishes, when a CA may be hidden' {
        $hiddenCa = Get-DirectoryObject -Dn "CN=CA2,CN=Enrollment Services,$script:pks" `
            -Class $null -Default 'pKIEnrollmentService'
        Use-AddedTarget -Published 'User' -Set @{ NoDescriptor = $true } -More $hiddenCa

        Test-MtAnssiAdPkiAnyPurposeTemplate | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'CA2.*list of templates of a CA may be missing'
    }

    It 'is skipped for a template that returned none of its attributes, whatever its kind' {
        Use-AddedTarget -Published 'Target_1' -Attribute @{ revision = $null
            'msPKI-Certificate-Name-Flag' = $null; pKIExtendedKeyUsage = $null }

        Test-MtAnssiAdPkiAnyPurposeTemplate | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'Target\\_1.*none of its attributes were returned'
    }

    It 'is skipped when a CA returned none of its attributes' {
        Use-AddedTarget -CaAttribute @{ certificateTemplates = $null; dNSHostName = $null }

        Test-MtAnssiAdPkiAnyPurposeTemplate | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'CA1.*attributes of the CA were not returned'
    }

    It 'says that a CA without a list of templates publishes none, or that it cannot be read' {
        Use-AddedTarget -CaAttribute @{ certificateTemplates = $null }

        Test-MtAnssiAdPkiAnyPurposeTemplate | Should -Be $true

        Assert-Detail -Result ('CA1 returned no list of templates: it publishes none, or the ' +
            'identity may not read it')
    }

    It 'says that an attribute that cannot be read looks like one that is not set' {
        Use-AddedTarget

        Test-MtAnssiAdPkiAnyPurposeTemplate | Should -Be $true

        Assert-Detail -Result 'looks like one that is not set'
    }

    It 'is skipped, and names the template, when a CA returned no list and the template may be published' {
        Use-AddedTarget -ByUsers -CaAttribute @{ certificateTemplates = $null }

        Test-MtAnssiAdPkiAnyPurposeTemplate | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'Target\\_1.*may be published'
    }

    It 'passes when a CA returned no list and nothing was left out' {
        Use-AddedTarget -CaAttribute @{ certificateTemplates = $null }

        Test-MtAnssiAdPkiAnyPurposeTemplate | Should -Be $true

        Assert-Detail -Result 'CA1 returned no list of templates'
    }

    It 'still fails for a template that another CA publishes' {
        $second = Get-DirectoryObject -Dn "CN=CA2,CN=Enrollment Services,$script:pks" `
            -Class 'pKIEnrollmentService' -Attribute @{
            certificateTemplates = @('Target_1'); dNSHostName = @('ca2.contoso.com') }
        Use-AddedTarget -ByUsers -CaAttribute @{ certificateTemplates = $null } -More $second

        Test-MtAnssiAdPkiAnyPurposeTemplate | Should -Be $false
    }

    It 'passes without any CA, and says so' {
        Use-AddedTarget -ByUsers -NoCa

        Test-MtAnssiAdPkiAnyPurposeTemplate | Should -Be $true

        Assert-Detail -Result 'No enterprise CA was found'
    }

    It 'passes without any CA although a template was not read' {
        Use-AddedTarget -NoCa -Set @{ NoDescriptor = $true }

        Test-MtAnssiAdPkiAnyPurposeTemplate | Should -Be $true

        Assert-Detail -Result 'No enterprise CA was found'
    }

    It 'is skipped when an object below Enrollment Services hides its class' {
        $hiddenCa = Get-DirectoryObject -Dn "CN=CA2,CN=Enrollment Services,$script:pks" `
            -Class $null -Default 'pKIEnrollmentService'
        Use-AddedTarget -More $hiddenCa -NoCa

        Test-MtAnssiAdPkiAnyPurposeTemplate | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'CA2.*list of templates of a CA may be missing'
    }

    It 'fails when ordinary accounts may enroll in a template <Name>' -ForEach @(
        @{ Name = 'without usage'; Attribute = @{} }
        @{ Name = 'with Any Purpose'
            Attribute = @{ pKIExtendedKeyUsage = @('1.3.6.1.5.5.7.3.2', '2.5.29.37.0') } }
        @{ Name = 'with Any Application Policy'
            Attribute = @{ pKIExtendedKeyUsage = @('1.3.6.1.4.1.311.10.12.1') } }
        @{ Name = 'with Any Purpose as application policy'
            Attribute = @{ pKIExtendedKeyUsage = @('1.3.6.1.5.5.7.3.2')
                'msPKI-Certificate-Application-Policy' = @('2.5.29.37.0') } }
    ) {
        Use-AddedTarget -ByUsers -Attribute $Attribute

        Test-MtAnssiAdPkiAnyPurposeTemplate | Should -Be $false

        Assert-Detail -Result 'Target\\_1[\s\S]*\| Enroll \| High \|' -Severity 'High'
    }

    It 'passes for a template with a usage that is not any purpose' {
        Use-AddedTarget -ByUsers -Attribute @{ pKIExtendedKeyUsage = @('1.3.6.1.5.5.7.3.2') }

        Test-MtAnssiAdPkiAnyPurposeTemplate | Should -Be $true

        Assert-Detail -Result '0 published certificate templates'
    }

    It 'leaves out a template whose requester names the certificate (check 003)' {
        Use-AddedTarget -ByUsers -Attribute @{ 'msPKI-Certificate-Name-Flag' = @('1') }

        Test-MtAnssiAdPkiAnyPurposeTemplate | Should -Be $true
    }

    It 'passes and counts a template that <Name>' -ForEach @(
        @{ Name = 'needs an approval'; Attribute = @{ 'msPKI-Enrollment-Flag' = @('2') }
            Like = '1 templates of this kind need a manager approval' }
        @{ Name = 'needs authorized signatures'
            Attribute = @{ 'msPKI-RA-Signature' = @('1') }
            Like = '1 templates of this kind need a manager approval' }
        @{ Name = 'no CA publishes'; Attribute = @{}; Published = @('User')
            Like = '1 templates of this kind are published by no CA' }
    ) {
        $published = if ($Published) { $Published } else { @('Target_1') }
        Use-AddedTarget -ByUsers -Attribute $Attribute -Published $published

        Test-MtAnssiAdPkiAnyPurposeTemplate | Should -Be $true

        Assert-Detail -Result $Like
    }

    It 'is skipped when <Name>' -ForEach @(
        @{ Name = 'the name flags of a template are hidden'; Like = 'name flags were not returned'
            Set = @{ Attribute = @{ 'msPKI-Certificate-Name-Flag' = $null } } }
        @{ Name = 'its permissions are hidden'; Set = @{ Set = @{ NoDescriptor = $true } }
            Like = 'descriptor was not returned' }
        @{ Name = 'a CA publishes a template that was not found'
            Set = @{ Published = @('Gone_1') }; Like = 'Gone\\_1 \(A CA publishes it' }
    ) {
        Use-AddedTarget @Set

        Test-MtAnssiAdPkiAnyPurposeTemplate | Should -BeNullOrEmpty

        Assert-Detail -Skipped $Like
    }

    It 'fails for a right although another template was not read' {
        $hidden = Get-AddedTemplate -Name 'Hidden_1' -Set @{ NoDescriptor = $true }
        Use-AddedTarget -ByUsers -More $hidden -Published 'Target_1', 'Hidden_1'

        Test-MtAnssiAdPkiAnyPurposeTemplate | Should -Be $false

        Assert-Detail -Result 'Hidden\\_1'
    }

    Context 'List Object mode' {
        It 'is skipped when dSHeuristics turns the mode on' {
            Use-AddedTarget
            $script:fixtureState.Configuration.DsHeuristics = '001'

            Test-MtAnssiAdPkiAnyPurposeTemplate | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'List Object mode is on'
        }

        It 'fails for a right all the same' {
            Use-AddedTarget -ByUsers
            $script:fixtureState.Configuration.DsHeuristics = '001'

            Test-MtAnssiAdPkiAnyPurposeTemplate | Should -Be $false
        }
    }

    Context 'data that could not be read' {
        It 'is skipped when the privileged accounts cannot be listed' {
            Use-PermissionAd -Privileged @{ User = @() }

            Test-MtAnssiAdPkiAnyPurposeTemplate | Should -BeNullOrEmpty
        }

        It 'is skipped with the error when the directory cannot be read' {
            Use-AddedTarget
            Mock Search-MtAnssiAdObjectSecurity -ModuleName Maester -MockWith { throw 'Down.' }

            Test-MtAnssiAdPkiAnyPurposeTemplate | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'Down\.'
        }

        It 'judges the templates when the CA certificates cannot be read' {
            Use-AddedTarget -ByUsers
            Mock Search-MtAnssiAdCaCertificate -ModuleName Maester -MockWith { throw 'Down.' }

            Test-MtAnssiAdPkiAnyPurposeTemplate | Should -Be $false

            Assert-Detail -Result 'certificates of the CAs .*Down\.'
        }

        It 'names a right that may be legitimate, and is skipped, with an incomplete list' {
            $privileged = @{ Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }
            Use-AddedTarget -Ace @(Get-StrangerAce -Sid "$script:otherDomain-1105") `
                -Privileged $privileged

            Test-MtAnssiAdPkiAnyPurposeTemplate | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'may be legitimate'
        }
    }
}
