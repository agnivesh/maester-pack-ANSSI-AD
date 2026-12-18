BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPermissionFixture.ps1"
    . "$PSScriptRoot/Initialize-AnssiAddedTemplateFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.103.ps1"
    Import-AnssiPackFile -Path $script:testFile

    $script:policy = '1.3.6.1.4.1.311.21.8.1.2'
    $script:groupDn = 'CN=Esc13 Group,CN=Users,DC=contoso,DC=com'

    function Test-MtAnssiAdPkiOidGroupTemplate {
        InModuleScope Maester { Test-MtAnssiAdPkiOidGroupTemplate }
    }

    # A template with the issuance policy, and the OID object that links it to a group.
    function Use-OidTarget {
        param([hashtable] $Attribute = @{}, [hashtable] $Set = @{}, [string[]] $Published,
            [switch] $ByUsers, [hashtable] $Privileged = @{}, [object[]] $More = @(),
            [string] $Group = $script:groupDn, [switch] $NoOid, [switch] $NoCa,
            [switch] $NoCaContainer, [switch] $HideCaContainer,
            [hashtable] $CaAttribute = @{})
        $value = @{ 'msPKI-Certificate-Policy' = @($script:policy) }
        foreach ($key in $Attribute.Keys) { $value[$key] = $Attribute[$key] }
        $other = @(Get-FixtureGroup) + @(Get-FixtureObject -Name 'Esc13 Group' -Rid '1300' -Extra @{
                GroupScope = 'Universal' })
        if (-not $Privileged.ContainsKey('Group')) { $Privileged.Group = $other }
        $oid = if ($NoOid) { @() } else {
            Get-AddedOid -Name '1.A' -Oid $script:policy -Group $Group }
        $parameters = @{ Attribute = $value; Set = $Set; ByUsers = $ByUsers
            Privileged = $Privileged; More = @($oid) + $More; NoCa = $NoCa
            NoCaContainer = $NoCaContainer; HideCaContainer = $HideCaContainer
            CaAttribute = $CaAttribute }
        if ($Published) { $parameters.Published = $Published }
        Use-AddedTarget @parameters
    }
}

Describe 'Test-MtAnssiAdPkiOidGroupTemplate' {
    BeforeEach { Initialize-PrivilegedTest }

    It 'passes when only administrators may enroll in a template linked to a group' {
        Use-OidTarget

        Test-MtAnssiAdPkiOidGroupTemplate | Should -Be $true

        Assert-Detail -Result '1 published certificate templates whose issuance policy' `
            -Severity 'High'
    }

    It 'passes with the templates that Windows installs' {
        Use-DefaultForest

        Test-MtAnssiAdPkiOidGroupTemplate | Should -Be $true

        Assert-Detail -Result 'the 0 published certificate templates'
    }

    It 'is skipped, and says why, when the container of the CAs <Name>' -ForEach @(
        @{ Name = 'was not returned'; Switch = @{ NoCaContainer = $true } }
        @{ Name = 'hides its class'; Switch = @{ HideCaContainer = $true } }
    ) {
        Use-OidTarget -NoCa -ByUsers @Switch

        Test-MtAnssiAdPkiOidGroupTemplate | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'list of CAs could not be read' `
            -Without 'templates of a CA may be missing'
    }

    It 'says that a CA hidden by a deny on List Contents cannot be noticed' {
        Use-OidTarget -NoCa

        Test-MtAnssiAdPkiOidGroupTemplate | Should -Be $true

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
        Use-OidTarget -Published $Published -Set @{ NoDescriptor = $true }

        Test-MtAnssiAdPkiOidGroupTemplate | Should -Be $Expected

        if ($Expected) { Assert-Detail -Result $Like } else { Assert-Detail -Skipped $Like }
    }

    It 'is skipped for an unread template that no CA publishes, when a CA may be hidden' {
        $hiddenCa = Get-DirectoryObject -Dn "CN=CA2,CN=Enrollment Services,$script:pks" `
            -Class $null -Default 'pKIEnrollmentService'
        Use-OidTarget -Published 'User' -Set @{ NoDescriptor = $true } -More $hiddenCa

        Test-MtAnssiAdPkiOidGroupTemplate | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'CA2.*list of templates of a CA may be missing'
    }

    It 'is skipped for a template that returned none of its attributes, whatever its kind' {
        Use-OidTarget -Published 'Target_1' -Attribute @{ revision = $null
            'msPKI-Certificate-Name-Flag' = $null; pKIExtendedKeyUsage = $null }

        Test-MtAnssiAdPkiOidGroupTemplate | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'Target\\_1.*none of its attributes were returned'
    }

    It 'is skipped when a CA returned none of its attributes' {
        Use-OidTarget -CaAttribute @{ certificateTemplates = $null; dNSHostName = $null }

        Test-MtAnssiAdPkiOidGroupTemplate | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'CA1.*attributes of the CA were not returned'
    }

    It 'says that a CA without a list of templates publishes none, or that it cannot be read' {
        Use-OidTarget -CaAttribute @{ certificateTemplates = $null }

        Test-MtAnssiAdPkiOidGroupTemplate | Should -Be $true

        Assert-Detail -Result ('CA1 returned no list of templates: it publishes none, or the ' +
            'identity may not read it')
    }

    It 'says that an attribute that cannot be read looks like one that is not set' {
        Use-OidTarget

        Test-MtAnssiAdPkiOidGroupTemplate | Should -Be $true

        Assert-Detail -Result 'looks like one that is not set'
    }

    It 'is skipped, and names the template, when a CA returned no list and the template may be published' {
        Use-OidTarget -ByUsers -CaAttribute @{ certificateTemplates = $null }

        Test-MtAnssiAdPkiOidGroupTemplate | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'Target\\_1.*may be published'
    }

    It 'passes when a CA returned no list and nothing was left out' {
        Use-OidTarget -CaAttribute @{ certificateTemplates = $null }

        Test-MtAnssiAdPkiOidGroupTemplate | Should -Be $true

        Assert-Detail -Result 'CA1 returned no list of templates'
    }

    It 'still fails for a template that another CA publishes' {
        $second = Get-DirectoryObject -Dn "CN=CA2,CN=Enrollment Services,$script:pks" `
            -Class 'pKIEnrollmentService' -Attribute @{
            certificateTemplates = @('Target_1'); dNSHostName = @('ca2.contoso.com') }
        Use-OidTarget -ByUsers -CaAttribute @{ certificateTemplates = $null } -More $second

        Test-MtAnssiAdPkiOidGroupTemplate | Should -Be $false
    }

    It 'passes without any CA, and says so' {
        Use-OidTarget -ByUsers -NoCa

        Test-MtAnssiAdPkiOidGroupTemplate | Should -Be $true

        Assert-Detail -Result 'No enterprise CA was found'
    }

    It 'passes without any CA although a template was not read' {
        Use-OidTarget -NoCa -Set @{ NoDescriptor = $true }

        Test-MtAnssiAdPkiOidGroupTemplate | Should -Be $true

        Assert-Detail -Result 'No enterprise CA was found'
    }

    It 'is skipped when an object below Enrollment Services hides its class' {
        $hiddenCa = Get-DirectoryObject -Dn "CN=CA2,CN=Enrollment Services,$script:pks" `
            -Class $null -Default 'pKIEnrollmentService'
        Use-OidTarget -More $hiddenCa -NoCa

        Test-MtAnssiAdPkiOidGroupTemplate | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'CA2.*list of templates of a CA may be missing'
    }

    It 'says that a linked group is not a universal group, and reports it all the same' {
        $global = Get-FixtureObject -Name 'Esc13 Group' -Rid '1300' -Extra @{
            GroupScope = 'Global' }
        Use-OidTarget -ByUsers -Privileged @{ Group = @(Get-FixtureGroup) + $global }

        Test-MtAnssiAdPkiOidGroupTemplate | Should -Be $false

        Assert-Detail -Result ('It is a Global group, not a universal one' +
            '[\s\S]*reported all the same')
    }

    It 'is skipped when the OID container hides its class' {
        $container = Get-DirectoryObject -Dn "CN=OID,$script:pks" -Class $null `
            -Default 'msPKI-Enterprise-Oid'
        Use-OidTarget -More $container

        Test-MtAnssiAdPkiOidGroupTemplate | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'CN=OID.*class of the object was not returned'
    }

    It 'judges a group of scope <Scope> and category <Category>' -ForEach @(
        @{ Scope = 'Unknown'; Category = 'Distribution';
            Like = 'scope of the group was not read'; Not = 'distribution' }
        @{ Scope = ''; Category = 'Security';
            Like = 'scope of the group was not read'; Not = 'distribution' }
        @{ Scope = 'Universal'; Category = 'Distribution';
            Like = 'a distribution group, not a security group'
            Not = 'scope of the group was not read' }
    ) {
        $odd = Get-FixtureObject -Name 'Esc13 Group' -Rid '1300' -Extra @{
            GroupScope = $Scope; GroupCategory = $Category }
        Use-OidTarget -ByUsers -Privileged @{ Group = @(Get-FixtureGroup) + $odd }

        Test-MtAnssiAdPkiOidGroupTemplate | Should -Be $false

        Assert-Detail -Result $Like -Without $Not
    }

    It 'fails for a template whose usage is Any Application Policy' {
        Use-OidTarget -ByUsers -Attribute @{
            pKIExtendedKeyUsage = @('1.3.6.1.4.1.311.10.12.1') }

        Test-MtAnssiAdPkiOidGroupTemplate | Should -Be $false
    }

    It 'passes in a forest without any link' {
        Use-AddedTarget -ByUsers -Attribute @{ 'msPKI-Certificate-Policy' = @($script:policy) }

        Test-MtAnssiAdPkiOidGroupTemplate | Should -Be $true

        Assert-Detail -Result '0 published certificate templates'
    }

    It 'fails when ordinary accounts may enroll, names the group and says that a CA publishes it' {
        Use-OidTarget -ByUsers

        Test-MtAnssiAdPkiOidGroupTemplate | Should -Be $false

        Assert-Detail -Severity 'High' -Result (
            'Esc13 Group: not in the privileged set that was read[\s\S]*' +
            'works today: Target\\_1[\s\S]*' +
            'Target\\_1,[^|]*\\\(gives Esc13 Group\\\)[\s\S]*\| Enroll \| High \|')
    }

    It 'says that a group is privileged when it is in a privileged group' {
        Use-OidTarget -ByUsers -Privileged @{
            Member = @{ 'Domain Admins' = @('alice', 'Esc13 Group') } }

        Test-MtAnssiAdPkiOidGroupTemplate | Should -Be $false

        Assert-Detail -Result 'Esc13 Group: in the privileged set, so a certificate'
    }

    It 'says that a group is not in the privileged set, which is incomplete' {
        Use-OidTarget -ByUsers -Privileged @{
            Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }

        Test-MtAnssiAdPkiOidGroupTemplate | Should -Be $false

        Assert-Detail -Result 'Esc13 Group: not in the privileged set that was read, which is'
    }

    It 'fails and says that a group of another domain is not known' {
        Use-OidTarget -ByUsers -Group 'CN=Far,CN=Users,DC=other,DC=com'

        Test-MtAnssiAdPkiOidGroupTemplate | Should -Be $false

        Assert-Detail -Result 'CN=Far,CN=Users,DC=other,DC=com: not among the collected groups'
    }

    It 'names the policies that have no OID object' {
        Use-OidTarget -ByUsers -Attribute @{ 'msPKI-Certificate-Policy' = @('1.2.3.4') }

        Test-MtAnssiAdPkiOidGroupTemplate | Should -Be $true

        Assert-Detail -Result ('1 issuance policies of published templates have no OID object' +
            '[\s\S]*1\.2\.3\.4 \(Target\\_1\)')
    }

    It 'passes for a template <Name>' -ForEach @(
        @{ Name = 'whose policy has no OID object'; NoOid = $true }
        @{ Name = 'for server authentication only'
            Attribute = @{ pKIExtendedKeyUsage = @('1.3.6.1.5.5.7.3.1') } }
        @{ Name = 'with another policy'
            Attribute = @{ 'msPKI-Certificate-Policy' = @('1.2.3.4') } }
    ) {
        Use-OidTarget -ByUsers -NoOid:([bool]$NoOid) -Attribute $Attribute

        Test-MtAnssiAdPkiOidGroupTemplate | Should -Be $true
    }

    It 'passes when the OID object is not linked' {
        Use-OidTarget -ByUsers -NoOid -More (Get-AddedOid -Name '1.A' -Oid $script:policy)

        Test-MtAnssiAdPkiOidGroupTemplate | Should -Be $true
    }

    It 'passes and counts a template that <Name>' -ForEach @(
        @{ Name = 'needs an approval'; Attribute = @{ 'msPKI-Enrollment-Flag' = @('2') }
            Like = '1 templates of this kind need a manager approval' }
        @{ Name = 'needs authorized signatures'; Attribute = @{ 'msPKI-RA-Signature' = @('1') }
            Like = '1 templates of this kind need a manager approval' }
        @{ Name = 'no CA publishes'; Attribute = @{}; Published = @('User')
            Like = '1 templates of this kind are published by no CA' }
    ) {
        $published = if ($Published) { $Published } else { @('Target_1') }
        Use-OidTarget -ByUsers -Attribute $Attribute -Published $published

        Test-MtAnssiAdPkiOidGroupTemplate | Should -Be $true

        Assert-Detail -Result $Like
    }

    It 'is skipped when <Name>' -ForEach @(
        @{ Name = 'its permissions are hidden'; Set = @{ Set = @{ NoDescriptor = $true } }
            Like = 'descriptor was not returned' }
        @{ Name = 'a CA publishes a template that was not found'
            Set = @{ Published = @('Gone_1') }; Like = 'Gone\\_1 \(A CA publishes it' }
    ) {
        Use-OidTarget @Set

        Test-MtAnssiAdPkiOidGroupTemplate | Should -BeNullOrEmpty

        Assert-Detail -Skipped $Like
    }

    It 'is skipped when an OID object hides its class' {
        $hidden = Get-DirectoryObject -Dn "CN=2.B,CN=OID,$script:pks" -Class $null `
            -Default 'msPKI-Enterprise-Oid' -Attribute @{ 'msPKI-Cert-Template-OID' = @('9.9') }
        Use-OidTarget -ByUsers:$false -More $hidden

        Test-MtAnssiAdPkiOidGroupTemplate | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'class of the object was not returned'
    }

    It 'is skipped when an OID object links a group but its policy was not returned' {
        $broken = Get-DirectoryObject -Dn "CN=2.B,CN=OID,$script:pks" `
            -Class 'msPKI-Enterprise-Oid' -Attribute @{ 'msDS-OIDToGroupLink' = @($script:groupDn) }
        Use-OidTarget -More $broken

        Test-MtAnssiAdPkiOidGroupTemplate | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'Its policy OID .* was not returned'
    }

    It 'is skipped when <Name>' -ForEach @(
        @{ Name = 'an OID object has no policy OID, whatever its link'
            Attribute = @{ 'msDS-OIDToGroupLink' = @() }
            Like = 'Its policy OID .* was not returned' }
        @{ Name = 'a link is not a distinguished name'
            Attribute = @{ 'msPKI-Cert-Template-OID' = @('9.9'); 'msDS-OIDToGroupLink' = @('x') }
            Like = 'not a distinguished name that can be read' }
    ) {
        $odd = Get-DirectoryObject -Dn "CN=2.B,CN=OID,$script:pks" `
            -Class 'msPKI-Enterprise-Oid' -Attribute $Attribute
        Use-OidTarget -More $odd

        Test-MtAnssiAdPkiOidGroupTemplate | Should -BeNullOrEmpty

        Assert-Detail -Skipped $Like
    }

    It 'fails for a right although an OID object was not read' {
        $hidden = Get-DirectoryObject -Dn "CN=2.B,CN=OID,$script:pks" -Class $null `
            -Default 'msPKI-Enterprise-Oid' -Attribute @{ 'msPKI-Cert-Template-OID' = @('9.9') }
        Use-OidTarget -ByUsers -More $hidden

        Test-MtAnssiAdPkiOidGroupTemplate | Should -Be $false

        Assert-Detail -Result 'class of the object was not returned'
    }

    It 'is skipped for a template that hides its class and its policies' {
        $hidden = Get-AddedTemplate -Name 'Hidden_1' -Set @{ Class = $null }
        Use-OidTarget -More $hidden -Published 'Target_1', 'Hidden_1'

        Test-MtAnssiAdPkiOidGroupTemplate | Should -BeNullOrEmpty

        Assert-Detail -Skipped 'Hidden'
    }

    Context 'List Object mode' {
        It 'is skipped when dSHeuristics turns the mode on' {
            Use-OidTarget
            $script:fixtureState.Configuration.DsHeuristics = '001'

            Test-MtAnssiAdPkiOidGroupTemplate | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'List Object mode is on'
        }

        It 'fails for a right all the same' {
            Use-OidTarget -ByUsers
            $script:fixtureState.Configuration.DsHeuristics = '001'

            Test-MtAnssiAdPkiOidGroupTemplate | Should -Be $false
        }
    }

    Context 'data that could not be read' {
        It 'is skipped with the error when the directory cannot be read' {
            Use-OidTarget
            Mock Search-MtAnssiAdObjectSecurity -ModuleName Maester -MockWith { throw 'Down.' }

            Test-MtAnssiAdPkiOidGroupTemplate | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'Down\.'
        }

        It 'names a right that may be legitimate, and is skipped, with an incomplete list' {
            $privileged = @{ Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }
            Use-OidTarget -Set @{ Ace = @(Get-StrangerAce -Sid "$script:otherDomain-1105") } `
                -Privileged $privileged

            Test-MtAnssiAdPkiOidGroupTemplate | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'may be legitimate'
        }
    }
}
