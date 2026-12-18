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
            [string] $Group = $script:groupDn, [switch] $NoOid)
        $value = @{ 'msPKI-Certificate-Policy' = @($script:policy) }
        foreach ($key in $Attribute.Keys) { $value[$key] = $Attribute[$key] }
        $other = @(Get-FixtureGroup) + @(Get-FixtureObject -Name 'Esc13 Group' -Rid '1300' -Extra @{
                GroupScope = 'Universal' })
        if (-not $Privileged.ContainsKey('Group')) { $Privileged.Group = $other }
        $oid = if ($NoOid) { @() } else {
            Get-AddedOid -Name '1.A' -Oid $script:policy -Group $Group }
        $parameters = @{ Attribute = $value; Set = $Set; ByUsers = $ByUsers
            Privileged = $Privileged; More = @($oid) + $More }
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

        Assert-Detail -Skipped 'policy OID was not returned'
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
        Use-OidTarget -More $hidden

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
