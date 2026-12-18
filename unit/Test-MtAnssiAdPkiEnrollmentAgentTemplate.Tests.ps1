BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPermissionFixture.ps1"
    . "$PSScriptRoot/Initialize-AnssiAddedTemplateFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.105.ps1"
    Import-AnssiPackFile -Path $script:testFile

    # The target template has the enrollment agent usage, unless the test gives another one.
    function Use-AgentTarget {
        param([hashtable] $Attribute = @{}, [hashtable] $Set = @{}, [hashtable[]] $Ace = @(),
            [string[]] $Published, [switch] $ByUsers, [hashtable] $Privileged = @{},
            [object[]] $More = @(), [switch] $NoCa, [switch] $NoCaContainer,
            [switch] $HideCaContainer, [hashtable] $CaAttribute = @{})
        $value = @{ pKIExtendedKeyUsage = @('1.3.6.1.4.1.311.20.2.1') }
        foreach ($key in $Attribute.Keys) { $value[$key] = $Attribute[$key] }
        $parameters = @{ Attribute = $value; Set = $Set; Ace = $Ace; ByUsers = $ByUsers
            Privileged = $Privileged; More = $More; NoCa = $NoCa
            NoCaContainer = $NoCaContainer; HideCaContainer = $HideCaContainer
            CaAttribute = $CaAttribute }
        if ($Published) { $parameters.Published = $Published }
        Use-AddedTarget @parameters
    }

    function Test-MtAnssiAdPkiEnrollmentAgentTemplate {
        InModuleScope Maester { Test-MtAnssiAdPkiEnrollmentAgentTemplate }
    }
}

Describe 'Test-MtAnssiAdPkiEnrollmentAgentTemplate' {
    BeforeEach { Initialize-PrivilegedTest }

    It 'passes when only administrators may enroll in an enrollment agent template' {
        Use-AgentTarget

        Test-MtAnssiAdPkiEnrollmentAgentTemplate | Should -Be $true

        Assert-Detail -Result '1 published certificate templates that give an enrollment agent' `
            -Severity 'High'
    }

    It 'passes with the templates that Windows installs' {
        Use-DefaultForest

        Test-MtAnssiAdPkiEnrollmentAgentTemplate | Should -Be $true

        Assert-Detail -Result ('the 0 published certificate templates[\s\S]*' +
            '4 templates of this kind are published by no CA')
    }

    It 'leaves a template that also has Any Purpose to check 104' {
        Use-AgentTarget -ByUsers -Attribute @{
            pKIExtendedKeyUsage = @('1.3.6.1.4.1.311.20.2.1', '2.5.29.37.0') }

        Test-MtAnssiAdPkiEnrollmentAgentTemplate | Should -Be $true
    }

    It 'is skipped, and says why, when the container of the CAs <Name>' -ForEach @(
        @{ Name = 'was not returned'; Switch = @{ NoCaContainer = $true } }
        @{ Name = 'hides its class'; Switch = @{ HideCaContainer = $true } }
    ) {
        Use-AgentTarget -NoCa -ByUsers @Switch

        Test-MtAnssiAdPkiEnrollmentAgentTemplate | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'list of CAs could not be read' `
            -Without 'templates of a CA may be missing'
    }

    It 'says that a CA hidden by a deny on List Contents cannot be noticed' {
        Use-AgentTarget -NoCa

        Test-MtAnssiAdPkiEnrollmentAgentTemplate | Should -Be $true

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
        Use-AgentTarget -Published $Published -Set @{ NoDescriptor = $true }

        Test-MtAnssiAdPkiEnrollmentAgentTemplate | Should -Be $Expected

        if ($Expected) { Assert-Detail -Result $Like } else { Assert-Detail -Skipped $Like }
    }

    It 'is skipped for an unread template that no CA publishes, when a CA may be hidden' {
        $hiddenCa = Get-DirectoryObject -Dn "CN=CA2,CN=Enrollment Services,$script:pks" `
            -Class $null -Default 'pKIEnrollmentService'
        Use-AgentTarget -Published 'User' -Set @{ NoDescriptor = $true } -More $hiddenCa

        Test-MtAnssiAdPkiEnrollmentAgentTemplate | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'CA2.*list of templates of a CA may be missing'
    }

    It 'is skipped for a template that returned none of its attributes, whatever its kind' {
        Use-AgentTarget -Published 'Target_1' -Attribute @{ revision = $null
            'msPKI-Certificate-Name-Flag' = $null; pKIExtendedKeyUsage = $null }

        Test-MtAnssiAdPkiEnrollmentAgentTemplate | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'Target\\_1.*none of its attributes were returned'
    }

    It 'is skipped when a CA returned none of its attributes' {
        Use-AgentTarget -CaAttribute @{ certificateTemplates = $null; dNSHostName = $null }

        Test-MtAnssiAdPkiEnrollmentAgentTemplate | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'CA1.*attributes of the CA were not returned'
    }

    It 'says that a CA without a list of templates publishes none, or that it cannot be read' {
        Use-AgentTarget -CaAttribute @{ certificateTemplates = $null }

        Test-MtAnssiAdPkiEnrollmentAgentTemplate | Should -Be $true

        Assert-Detail -Result ('CA1 returned no list of templates: it publishes none, or the ' +
            'identity may not read it')
    }

    It 'says that an attribute that cannot be read looks like one that is not set' {
        Use-AgentTarget

        Test-MtAnssiAdPkiEnrollmentAgentTemplate | Should -Be $true

        Assert-Detail -Result 'looks like one that is not set'
    }

    It 'leaves a template that also has Any Application Policy to check 104' {
        Use-AgentTarget -ByUsers -Attribute @{
            pKIExtendedKeyUsage = @('1.3.6.1.4.1.311.20.2.1', '1.3.6.1.4.1.311.10.12.1') }

        Test-MtAnssiAdPkiEnrollmentAgentTemplate | Should -Be $true
    }

    It 'is skipped, and names the template, when a CA returned no list and the template may be published' {
        Use-AgentTarget -ByUsers -CaAttribute @{ certificateTemplates = $null }

        Test-MtAnssiAdPkiEnrollmentAgentTemplate | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'Target\\_1.*may be published'
    }

    It 'passes when a CA returned no list and nothing was left out' {
        Use-AgentTarget -CaAttribute @{ certificateTemplates = $null }

        Test-MtAnssiAdPkiEnrollmentAgentTemplate | Should -Be $true

        Assert-Detail -Result 'CA1 returned no list of templates'
    }

    It 'still fails for a template that another CA publishes' {
        $second = Get-DirectoryObject -Dn "CN=CA2,CN=Enrollment Services,$script:pks" `
            -Class 'pKIEnrollmentService' -Attribute @{
            certificateTemplates = @('Target_1'); dNSHostName = @('ca2.contoso.com') }
        Use-AgentTarget -ByUsers -CaAttribute @{ certificateTemplates = $null } -More $second

        Test-MtAnssiAdPkiEnrollmentAgentTemplate | Should -Be $false
    }

    It 'passes without any CA, and says so' {
        Use-AgentTarget -ByUsers -NoCa

        Test-MtAnssiAdPkiEnrollmentAgentTemplate | Should -Be $true

        Assert-Detail -Result 'No enterprise CA was found'
    }

    It 'passes without any CA although a template was not read' {
        Use-AgentTarget -NoCa -Set @{ NoDescriptor = $true }

        Test-MtAnssiAdPkiEnrollmentAgentTemplate | Should -Be $true

        Assert-Detail -Result 'No enterprise CA was found'
    }

    It 'is skipped when an object below Enrollment Services hides its class' {
        $hiddenCa = Get-DirectoryObject -Dn "CN=CA2,CN=Enrollment Services,$script:pks" `
            -Class $null -Default 'pKIEnrollmentService'
        Use-AgentTarget -More $hiddenCa -NoCa

        Test-MtAnssiAdPkiEnrollmentAgentTemplate | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'CA2.*list of templates of a CA may be missing'
    }

    It 'fails when ordinary accounts may enroll in a template <Name>' -ForEach @(
        @{ Name = 'for the enrollment agent usage'
            Attribute = @{ pKIExtendedKeyUsage = @('1.3.6.1.4.1.311.20.2.1') } }
        @{ Name = 'whose requester names the certificate'
            Attribute = @{ pKIExtendedKeyUsage = @('1.3.6.1.4.1.311.20.2.1')
                'msPKI-Certificate-Name-Flag' = @('1') } }
        @{ Name = 'with the usage as application policy'
            Attribute = @{ pKIExtendedKeyUsage = @('1.3.6.1.5.5.7.3.2')
                'msPKI-Certificate-Application-Policy' = @('1.3.6.1.4.1.311.20.2.1') } }
    ) {
        Use-AgentTarget -ByUsers -Attribute $Attribute

        Test-MtAnssiAdPkiEnrollmentAgentTemplate | Should -Be $false

        Assert-Detail -Result 'not proven[\s\S]*Target\\_1[\s\S]*\| Enroll \| High \|' `
            -Severity 'High'
    }

    It 'passes for a template without that usage: <Name>' -ForEach @(
        @{ Name = 'a logon usage'; Attribute = @{ pKIExtendedKeyUsage = @('1.3.6.1.5.5.7.3.2') } }
        @{ Name = 'no usage at all'; Attribute = @{ pKIExtendedKeyUsage = @() } }
    ) {
        Use-AgentTarget -ByUsers -Attribute $Attribute

        Test-MtAnssiAdPkiEnrollmentAgentTemplate | Should -Be $true

        Assert-Detail -Result '0 published certificate templates'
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
        Use-AgentTarget -ByUsers -Attribute $Attribute -Published $published

        Test-MtAnssiAdPkiEnrollmentAgentTemplate | Should -Be $true

        Assert-Detail -Result $Like
    }

    It 'is skipped when <Name>' -ForEach @(
        @{ Name = 'its permissions are hidden'; Set = @{ Set = @{ NoDescriptor = $true } }
            Like = 'descriptor was not returned' }
        @{ Name = 'a CA publishes a template that was not found'
            Set = @{ Published = @('Gone_1') }; Like = 'Gone\\_1 \(A CA publishes it' }
    ) {
        Use-AgentTarget @Set

        Test-MtAnssiAdPkiEnrollmentAgentTemplate | Should -BeNullOrEmpty

        Assert-Detail -Skipped $Like
    }

    It 'fails for a right although another template was not read' {
        $hidden = Get-AddedTemplate -Name 'Hidden_1' -Set @{ NoDescriptor = $true } -Attribute @{
            pKIExtendedKeyUsage = @('1.3.6.1.4.1.311.20.2.1') }
        Use-AgentTarget -ByUsers -More $hidden -Published 'Target_1', 'Hidden_1'

        Test-MtAnssiAdPkiEnrollmentAgentTemplate | Should -Be $false

        Assert-Detail -Result 'Hidden\\_1'
    }

    It 'is skipped for a template that hides its class and its usage' {
        $hidden = Get-AddedTemplate -Name 'Hidden_1' -Set @{ Class = $null } -Attribute @{
            pKIExtendedKeyUsage = $null }
        Use-AgentTarget -More $hidden -Published 'Target_1', 'Hidden_1'

        Test-MtAnssiAdPkiEnrollmentAgentTemplate | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'Hidden'
    }

    Context 'List Object mode' {
        It 'is skipped when dSHeuristics turns the mode on' {
            Use-AgentTarget
            $script:fixtureState.Configuration.DsHeuristics = '001'

            Test-MtAnssiAdPkiEnrollmentAgentTemplate | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'List Object mode is on'
        }

        It 'fails for a right all the same' {
            Use-AgentTarget -ByUsers
            $script:fixtureState.Configuration.DsHeuristics = '001'

            Test-MtAnssiAdPkiEnrollmentAgentTemplate | Should -Be $false
        }
    }

    Context 'data that could not be read' {
        It 'is skipped when the privileged accounts cannot be listed' {
            Use-PermissionAd -Privileged @{ User = @() }

            Test-MtAnssiAdPkiEnrollmentAgentTemplate | Should -BeNullOrEmpty
        }

        It 'is skipped with the error when the directory cannot be read' {
            Use-AgentTarget
            Mock Search-MtAnssiAdObjectSecurity -ModuleName Maester -MockWith { throw 'Down.' }

            Test-MtAnssiAdPkiEnrollmentAgentTemplate | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'Down\.'
        }

        It 'judges the templates when the CA certificates cannot be read' {
            Use-AgentTarget -ByUsers
            Mock Search-MtAnssiAdCaCertificate -ModuleName Maester -MockWith { throw 'Down.' }

            Test-MtAnssiAdPkiEnrollmentAgentTemplate | Should -Be $false

            Assert-Detail -Result 'certificates of the CAs .*Down\.'
        }

        It 'names a right that may be legitimate, and is skipped, with an incomplete list' {
            $privileged = @{ Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }
            Use-AgentTarget -Ace @(Get-StrangerAce -Sid "$script:otherDomain-1105") `
                -Privileged $privileged

            Test-MtAnssiAdPkiEnrollmentAgentTemplate | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'may be legitimate'
        }
    }
}
