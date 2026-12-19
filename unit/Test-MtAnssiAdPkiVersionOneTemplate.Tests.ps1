BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPermissionFixture.ps1"
    . "$PSScriptRoot/Initialize-AnssiAddedTemplateFixture.ps1"

    Import-AnssiPackFile -Path "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.110.ps1"

    function Test-MtAnssiAdPkiVersionOneTemplate {
        InModuleScope Maester { Test-MtAnssiAdPkiVersionOneTemplate }
    }

    # A template like Web Server: version 1, server authentication, named by the requester.
    function Use-WebServer {
        param([hashtable] $Attribute = @{}, [switch] $OnlyAdministrators, [hashtable] $More = @{})
        $value = @{ 'msPKI-Template-Schema-Version' = @('1')
            'msPKI-Certificate-Name-Flag' = @('1'); pKIExtendedKeyUsage = @('1.3.6.1.5.5.7.3.1') }
        foreach ($key in $Attribute.Keys) { $value[$key] = $Attribute[$key] }
        Use-AddedTarget -Attribute $value -ByUsers:(-not $OnlyAdministrators) @More
    }
}

Describe 'Test-MtAnssiAdPkiVersionOneTemplate' {
    BeforeEach { Initialize-PrivilegedTest }

    It 'fails when ordinary accounts may enroll, and names the update of the CA' {
        Use-WebServer

        Test-MtAnssiAdPkiVersionOneTemplate | Should -Be $false

        Assert-Detail -Severity 'High' `
            -Result 'CVE-2024-49019[\s\S]*Target\\_1[\s\S]*\| Enroll \| High \|'
    }

    It 'fails for a template <Name>' -ForEach @(
        @{ Name = 'whose requester supplies the alternative name only'
            Attribute = @{ 'msPKI-Certificate-Name-Flag' = @('65536') } }
        @{ Name = 'without a schema version, which the CA treats as version 1'
            Attribute = @{ 'msPKI-Template-Schema-Version' = $null } }
        @{ Name = 'with another usage that is not for logon'
            Attribute = @{ pKIExtendedKeyUsage = @('1.3.6.1.5.5.7.3.4') } }
    ) {
        Use-WebServer -Attribute $Attribute

        Test-MtAnssiAdPkiVersionOneTemplate | Should -Be $false
    }

    It 'passes with the templates that Windows installs' {
        Use-DefaultForest

        Test-MtAnssiAdPkiVersionOneTemplate | Should -Be $true

        # Web Server is the only one that the default CA publishes.
        Assert-Detail -Result 'the 1 published version 1 certificate templates' -Severity 'High'
    }

    It 'passes when only administrators may enroll' {
        Use-WebServer -OnlyAdministrators

        Test-MtAnssiAdPkiVersionOneTemplate | Should -Be $true
    }

    It 'leaves out a template <Name>' -ForEach @(
        @{ Name = 'of version 2'; Attribute = @{ 'msPKI-Template-Schema-Version' = @('2') } }
        @{ Name = 'that takes the name from the directory'
            Attribute = @{ 'msPKI-Certificate-Name-Flag' = @('402653184') } }
        @{ Name = 'for logon (check 003)'
            Attribute = @{ pKIExtendedKeyUsage = @('1.3.6.1.5.5.7.3.1', '1.3.6.1.5.5.7.3.2') } }
        @{ Name = 'without usage (check 003)'; Attribute = @{ pKIExtendedKeyUsage = $null } }
        @{ Name = 'for any purpose (check 003)'
            Attribute = @{ pKIExtendedKeyUsage = @('2.5.29.37.0') } }
        @{ Name = 'for enrollment agents (check 105)'
            Attribute = @{ pKIExtendedKeyUsage = @('1.3.6.1.4.1.311.20.2.1') } }
    ) {
        Use-WebServer -Attribute $Attribute

        Test-MtAnssiAdPkiVersionOneTemplate | Should -Be $true

        Assert-Detail -Result 'the 0 published version 1 certificate templates'
    }

    It 'passes and counts a template that <Name>' -ForEach @(
        @{ Name = 'needs an approval'; Attribute = @{ 'msPKI-Enrollment-Flag' = @('2') }; More = @{}
            Like = '1 templates of this kind need a manager approval' }
        @{ Name = 'no CA publishes'; Attribute = @{}; More = @{ Published = @('User') }
            Like = '1 templates of this kind are published by no CA' }
    ) {
        Use-WebServer -Attribute $Attribute -More $More

        Test-MtAnssiAdPkiVersionOneTemplate | Should -Be $true

        Assert-Detail -Result $Like
    }

    It 'is skipped when <Name>' -ForEach @(
        @{ Name = 'the name flags of a template are hidden'; Like = 'name flags were not returned'
            Attribute = @{ 'msPKI-Certificate-Name-Flag' = $null }; More = @{} }
        @{ Name = 'its permissions are hidden'; Like = 'descriptor was not returned'
            Attribute = @{}; More = @{ Set = @{ NoDescriptor = $true } } }
    ) {
        Use-WebServer -Attribute $Attribute -More $More

        Test-MtAnssiAdPkiVersionOneTemplate | Should -BeNullOrEmpty

        Assert-Detail -Skipped $Like
    }

    It '<Verdict> in List Object mode' -ForEach @(
        @{ Verdict = 'is skipped without a finding'; OnlyAdministrators = $true; Expected = $null }
        @{ Verdict = 'still fails for a finding'; OnlyAdministrators = $false; Expected = $false }
    ) {
        Use-WebServer -OnlyAdministrators:$OnlyAdministrators
        $script:fixtureState.Configuration.DsHeuristics = '001'

        Test-MtAnssiAdPkiVersionOneTemplate | Should -Be $Expected
    }

    It 'is skipped when the privileged accounts cannot be listed' {
        Use-PermissionAd -Privileged @{ User = @() }

        Test-MtAnssiAdPkiVersionOneTemplate | Should -BeNullOrEmpty
    }
}
