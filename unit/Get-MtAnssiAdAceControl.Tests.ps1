BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:user = 'S-1-5-21-1-2-3-1105'
    $script:guid = @{
        Member     = 'bf9679c0-0de6-11d0-a285-00aa003049e2'
        Reset      = '00299570-246d-11d0-a768-00aa006e0529'
        Replicate  = '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'
        KeyCred    = '5b47d60f-6090-40b2-9f37-2a4de88f3063'
        Rbcd       = '3f78c3e5-f79a-46bd-a0b8-9d18116ddc79'
        GpLink     = 'f30e3bbe-9ff0-11d1-b603-0000f80367c1'
        GpPath     = 'f30e3bc1-9ff0-11d1-b603-0000f80367c1'
        Spn        = 'f3a64788-5306-11d1-a9c5-0000f80367c1'
        AltId      = '00fbf30c-91fe-11d1-aebc-0000f80367c1'
        PublicInfo = 'e48d0154-bcf8-11d1-8702-00c04fb96050'
        ManagedBy  = '0296c120-40da-11d1-a9c0-0000f80367c1'
        Other      = 'bf967950-0de6-11d0-a285-00aa003049e2'
        Membership = 'bc0ac240-79a9-11d0-9020-00c04fc2d4cf'
        Restrict   = '4c164200-20c0-11d0-a768-00aa006e0529'
        Enroll     = '0e10c968-78fb-11d2-90d4-00c04f79dc55'
        AutoEnroll = 'a05b8cc2-17bc-4802-a710-e7c15ab866a2'
        DynamicList = '018849b0-a981-11d2-a9ff-00c04f8eedd8'
        DeviceList  = 'c975c901-6cea-4b6f-8319-d67f45449506'
        Device      = 'e8b2aff2-59a7-4eac-9a70-819adef701dd'
        PublicFolder = 'f0f8ffac-1191-11d0-a060-00aa006c33ed'
    }

    function Get-AceFixture {
        param(
            [string] $Type = 'Allow',
            [uint32] $Mask,
            [string] $ObjectType = '',
            [string] $Sid = $script:user,
            [bool] $InheritOnly = $false,
            [bool] $IsInherited = $false,
            [bool] $Inherits = $false,
            [string] $InheritedObjectType = ''
        )
        [PSCustomObject]@{
            Type = $Type; Mask = $Mask; ObjectType = $ObjectType
            InheritedObjectType = $InheritedObjectType; Inherits = $Inherits
            InheritOnly = $InheritOnly; IsInherited = $IsInherited; Sid = $Sid
        }
    }

    function Get-ClassGuid {
        param([string] $Name)
        if (-not $Name -or $Name -eq 'all') { return '' }
        InModuleScope Maester -Parameters @{ Name = $Name } {
            param($Name)
            Get-MtAnssiAdClassGuid -ObjectClass $Name
        }
    }

    function Get-TargetFixture {
        param(
            [object[]] $Ace = @(),
            [string[]] $Class = @('top', 'user'),
            [string] $Owner = 'S-1-5-21-1-2-3-512',
            [string] $Name = 'target'
        )
        [PSCustomObject]@{
            DistinguishedName = "CN=$Name,DC=x"
            Name              = $Name
            ObjectClass       = $Class
            OwnerSid          = $Owner
            Ace               = $Ace
        }
    }

    function Get-Control {
        param(
            [object[]] $Object, [string[]] $Trusted = @('S-1-5-18', 'S-1-5-21-1-2-3-512'),
            [AllowNull()] [object[]] $Rule
        )
        $parameters = @{ Object = $Object; Trusted = $Trusted; Rule = $Rule }
        InModuleScope Maester -Parameters $parameters {
            param($Object, $Trusted, $Rule)
            $set = [System.Collections.Generic.HashSet[string]]::new([string[]]$Trusted)
            $extra = @{}
            if ($null -ne $Rule) { $extra.Rule = $Rule }
            @(Get-MtAnssiAdAceControl -Object $Object -TrustedSid $set @extra)
        }
    }

    function Get-RuleFixture {
        param([string] $Control, [uint32] $Mask, [string] $ObjectType = '*')
        [PSCustomObject]@{
            Control = $Control; Level = 1; Mask = $Mask; ObjectType = $ObjectType
            Class = $null; IgnoreType = $null
        }
    }
}

Describe 'Get-MtAnssiAdAceControl' {
    It 'reports <Want> (level <Level>) for mask <Mask> on <On>' -ForEach @(
        @{ Mask = 0x10000000; Type = ''; On = 'user'; Want = 'GenericAll'; Level = 1 }
        @{ Mask = 0xF01FF; Type = ''; On = 'user'; Want = 'GenericAll'; Level = 1 }
        @{ Mask = 0xF01FE; Type = ''; On = 'user'; Want = 'WriteDacl'; Level = 1 }
        @{ Mask = 0x701FF; Type = ''; On = 'user'; Want = 'WriteDacl'; Level = 1 }
        @{ Mask = 0x40000; Type = ''; On = 'user'; Want = 'WriteDacl'; Level = 1 }
        @{ Mask = 0x80000; Type = ''; On = 'user'; Want = 'WriteOwner'; Level = 1 }
        @{ Mask = 0x40000000; Type = ''; On = 'user'; Want = 'GenericWrite'; Level = 1 }
        @{ Mask = 0x20; Type = ''; On = 'user'; Want = 'GenericWrite'; Level = 1 }
        @{ Mask = 0x100; Type = ''; On = 'user'; Want = 'AllExtendedRights'; Level = 1 }
        @{ Mask = 0x100; Type = 'Reset'; On = 'user'; Want = 'ResetPassword'; Level = 1 }
        @{ Mask = 0x100; Type = 'Replicate'; On = 'domainDNS'; Want = 'Replication'; Level = 1 }
        @{ Mask = 0x20; Type = 'Member'; On = 'group'; Want = 'WriteMember'; Level = 1 }
        @{ Mask = 0x8; Type = 'Member'; On = 'group'; Want = 'WriteMember'; Level = 1 }
        @{ Mask = 0x8; Type = ''; On = 'group'; Want = 'WriteMember'; Level = 1 }
        @{ Mask = 0x8; Type = ''; On = 'user'; Want = 'AllValidatedWrites'; Level = 2 }
        @{ Mask = 0x20; Type = 'Membership'; On = 'group'; Want = 'WriteMember'; Level = 1 }
        @{ Mask = 0x30; Type = 'Restrict'; On = 'user'; Want = 'ResourceDelegation'; Level = 1 }
        @{ Mask = 0x20; Type = 'KeyCred'; On = 'user'; Want = 'KeyCredentialLink'; Level = 1 }
        @{ Mask = 0x20; Type = 'Rbcd'; On = 'computer'; Want = 'ResourceDelegation'; Level = 1 }
        @{ Mask = 0x20; Type = 'GpLink'; On = 'organizationalUnit'; Want = 'GpLink'; Level = 1 }
        @{ Mask = 0x20; Type = 'GpLink'; On = 'site'; Want = 'GpLink'; Level = 1 }
        @{ Mask = 0x20; Type = 'GpLink'; On = 'domainDNS'; Want = 'GpLink'; Level = 1 }
        @{
            Mask = 0x20; Type = 'GpPath'; On = 'groupPolicyContainer'
            Want = 'GpoFilePath'; Level = 1
        }
        @{
            Mask = 0x20; Type = 'Other'; On = 'pKICertificateTemplate'
            Want = 'WriteTemplateProperty'; Level = 1
        }
        @{ Mask = 0x20; Type = ''; On = 'pKICertificateTemplate'; Want = 'GenericWrite'; Level = 1 }
        @{ Mask = 0x20; Type = 'Spn'; On = 'user'; Want = 'WriteSpn'; Level = 2 }
        @{ Mask = 0x8; Type = 'Spn'; On = 'computer'; Want = 'WriteSpn'; Level = 2 }
        @{ Mask = 0x20; Type = 'AltId'; On = 'user'; Want = 'WriteAltIdentity'; Level = 2 }
        @{
            Mask = 0x20; Type = 'PublicInfo'; On = 'user'
            Want = 'WritePublicInformation'; Level = 2
        }
        @{ Mask = 0x20; Type = 'ManagedBy'; On = 'computer'; Want = 'WriteManagedBy'; Level = 2 }
        @{ Mask = 0x1; Type = ''; On = 'container'; Want = 'CreateChild'; Level = 2 }
        @{
            Mask = 0x1; Type = 'Other'; On = 'groupPolicyContainer'
            Want = 'CreateChild'; Level = 2
        }
        @{ Mask = 0x1; Type = ''; On = 'domainDNS'; Want = 'CreateChild'; Level = 2 }
        @{ Mask = 0x1; Type = ''; On = 'configuration'; Want = 'CreateChild'; Level = 2 }
        @{ Mask = 0x1; Type = ''; On = 'dMD'; Want = 'CreateChild'; Level = 2 }
        @{ Mask = 0x1; Type = ''; On = 'msDFSR-ReplicationGroup'; Want = 'CreateChild'; Level = 2 }
        @{ Mask = 0x1; Type = ''; On = 'msDFSR-Topology'; Want = 'CreateChild'; Level = 2 }
        @{ Mask = 0x1; Type = ''; On = 'msDFSR-Content'; Want = 'CreateChild'; Level = 2 }
        @{ Mask = 0x1; Type = ''; On = 'msDFSR-LocalSettings'; Want = 'CreateChild'; Level = 2 }
        @{ Mask = 0x1; Type = ''; On = 'msDFSR-Subscriber'; Want = 'CreateChild'; Level = 2 }
        @{ Mask = 0x1; Type = ''; On = 'Container'; Want = 'CreateChild'; Level = 2 }
    ) {
        $objectType = ''
        if ($Type) { $objectType = $script:guid[$Type] }
        $ace = Get-AceFixture -Mask $Mask -ObjectType $objectType
        $object = Get-TargetFixture -Class @('top', $On) -Ace @($ace)

        $rows = Get-Control -Object @($object)

        $rows.Count | Should -Be 1
        $rows[0].Control | Should -BeExactly $Want
        $rows[0].Level | Should -Be $Level
        $rows[0].Sid | Should -BeExactly $script:user
        $rows[0].DistinguishedName | Should -BeExactly 'CN=target,DC=x'
        $rows[0].Name | Should -BeExactly 'target'
        $rows[0].IsInherited | Should -Be $false
    }

    It 'reports <Want> on <On>, which passes it on to <To>' -ForEach @(
        @{ Type = 'Member'; On = 'domainDNS'; To = 'all'; Want = 'WriteMember' }
        @{ Type = 'Member'; On = 'organizationalUnit'; To = 'group'; Want = 'WriteMember' }
        @{ Type = 'KeyCred'; On = 'domainDNS'; To = 'computer'; Want = 'KeyCredentialLink' }
        @{ Type = 'Rbcd'; On = 'domainDNS'; To = 'msDS-GroupManagedServiceAccount'
            Want = 'ResourceDelegation' }
        @{ Type = 'GpLink'; On = 'configuration'; To = 'site'; Want = 'GpLink' }
        @{ Type = 'ManagedBy'; On = 'domainDNS'; To = 'group'; Want = 'WriteManagedBy' }
        @{ Type = 'GpPath'; On = 'domainDNS'; To = 'groupPolicyContainer'; Want = 'GpoFilePath' }
    ) {
        $ace = Get-AceFixture -Mask 0x20 -ObjectType $script:guid[$Type] -Inherits $true `
            -InheritedObjectType (Get-ClassGuid $To)

        $rows = Get-Control -Object @(Get-TargetFixture -Class @('top', $On) -Ace @($ace))

        @($rows.Control) | Should -Be @($Want)
    }

    It 'reports nothing for <Type> on <On> when <Name>' -ForEach @(
        @{ Name = 'the entry is not passed on'; Type = 'Member'; On = 'domainDNS'
            Set = @{ Inherits = $false } }
        @{ Name = 'it is passed on to a class without it'; Type = 'Member'; On = 'domainDNS'
            To = 'user' }
        @{ Name = 'it is passed on to a class without it'; Type = 'GpPath'; On = 'domainDNS'
            To = 'user' }
        @{ Name = 'no object below has it'; Type = 'GpPath'; On = 'organizationalUnit' }
        @{ Name = 'no object below has it'; Type = 'Member'; On = 'configuration' }
    ) {
        $given = @{ Inherits = $true; InheritedObjectType = Get-ClassGuid $To }
        foreach ($key in $Set.Keys) { $given[$key] = $Set[$key] }
        $ace = Get-AceFixture -Mask 0x20 -ObjectType $script:guid[$Type] @given

        @(Get-Control -Object @(Get-TargetFixture -Class @('top', $On) -Ace @($ace))).Count |
            Should -Be 0
    }

    It 'lets only a deny entry that is passed on too cancel it: <Name>' -ForEach @(
        @{ Name = 'on the root alone'; Set = @{ Inherits = $false }; Count = 1 }
        @{ Name = 'for another class'; To = 'user'; Count = 1 }
        @{ Name = 'for every class'; Count = 0 }
        @{ Name = 'for the same class'; To = 'group'; Count = 0 }
    ) {
        $given = @{ Inherits = $true; InheritedObjectType = Get-ClassGuid $To }
        foreach ($key in $Set.Keys) { $given[$key] = $Set[$key] }
        $type = $script:guid['Member']
        $deny = Get-AceFixture -Type 'Deny' -Mask 0x20 -ObjectType $type @given
        $allow = Get-AceFixture -Mask 0x20 -ObjectType $type -Inherits $true `
            -InheritedObjectType (Get-ClassGuid 'group')
        $object = Get-TargetFixture -Class @('top', 'domainDNS') -Ace @($deny, $allow)

        @(Get-Control -Object @($object)).Count | Should -Be $Count
    }

    It 'lets a deny that stays on a <On> cancel an inherited allow: <Count> left' -ForEach @(
        @{ On = 'domainDNS'; Count = 1 }, @{ On = 'organizationalUnit'; Count = 1 }
        @{ On = 'configuration'; Count = 1 }, @{ On = 'container'; Count = 1 }
        @{ On = 'group'; Count = 0 }, @{ On = 'user'; Count = 0 }
    ) {
        $allow = Get-AceFixture -Mask 0x40000 -Inherits $true
        $stays = Get-AceFixture -Type 'Deny' -Mask 0x40000
        $passed = Get-AceFixture -Type 'Deny' -Mask 0x40000 -Inherits $true

        $object = Get-TargetFixture -Class @('top', $On) -Ace @($stays, $allow)
        @(Get-Control -Object @($object)).Count | Should -Be $Count
        $object = Get-TargetFixture -Class @('top', $On) -Ace @($passed, $allow)
        @(Get-Control -Object @($object)).Count | Should -Be 0
        $allow.Inherits = $false
        $object = Get-TargetFixture -Class @('top', $On) -Ace @($stays, $allow)
        @(Get-Control -Object @($object)).Count | Should -Be 0
    }

    It 'lets a deny on a root and one for what is below cancel an inherited allow together' {
        $allow = Get-AceFixture -Mask 0x40000 -Inherits $true
        $here = Get-AceFixture -Type 'Deny' -Mask 0x40000
        $below = Get-AceFixture -Type 'Deny' -Mask 0x40000 -Inherits $true -InheritOnly $true

        $cases = @{ Deny = @($here, $below); Count = 0 }, @{ Deny = @($below); Count = 1 }
        foreach ($case in $cases) {
            $object = Get-TargetFixture -Class @('top', 'domainDNS') -Ace ($case.Deny + $allow)
            @(Get-Control -Object @($object)).Count | Should -Be $case.Count
        }
    }

    It 'lets an inherited deny typed <Deny> cancel a write for <To>: <Count> left' -ForEach @(
        @{ Deny = 'domainDNS'; To = 'all'; Count = 1 }
        @{ Deny = ''; To = 'all'; Count = 0 }
        @{ Deny = 'group'; To = 'all'; Count = 0 }
        @{ Deny = 'group'; To = 'group'; Count = 0 }
    ) {
        $type = $script:guid['Member']
        $reach = @{ Mask = 0x20; Inherits = $true; InheritedObjectType = Get-ClassGuid $To }
        $object = Get-TargetFixture -Class @('top', 'domainDNS') -Ace @(
            Get-AceFixture -Type 'Deny' @reach -ObjectType (Get-ClassGuid $Deny)
            Get-AceFixture @reach -ObjectType $type)

        @(Get-Control -Object @($object)).Count | Should -Be $Count
    }

    It 'needs no deny on the root for a write that only concerns the groups below' {
        $object = Get-TargetFixture -Class @('top', 'domainDNS') -Ace @(
            Get-AceFixture -Type 'Deny' -Mask 0x20 -Inherits $true -InheritOnly $true
            Get-AceFixture -Mask 0x20 -Inherits $true -ObjectType (Get-ClassGuid 'group'))

        @(Get-Control -Object @($object)).Count | Should -Be 0
    }

    It 'judges a deny on <Deny> before an allow on <Allow>, mask <Mask>: <Want>' -ForEach @(
        @{ Deny = 'Membership'; Allow = 'Member'; On = 'group'; Mask = 0x20; Want = '' }
        @{ Deny = 'Restrict'; Allow = 'Rbcd'; On = 'computer'; Mask = 0x20; Want = '' }
        @{ Deny = 'PublicInfo'; Allow = 'Spn'; On = 'user'; Mask = 0x20; Want = '' }
        @{ Deny = 'PublicInfo'; Allow = 'AltId'; On = 'user'; Mask = 0x20; Want = '' }
        @{ Deny = 'Restrict'; Allow = 'Member'; On = 'group'; Mask = 0x20; Want = 'WriteMember' }
        @{ Deny = 'Member'; Allow = 'Membership'; On = 'group'; Mask = 0x20; Want = 'WriteMember' }
        @{ Deny = 'Membership'; Allow = 'Member'; On = 'group'; Mask = 0x8; Want = 'WriteMember' }
        @{ Deny = 'PublicInfo'; Allow = 'KeyCred'; On = 'user'; Mask = 0x20
            Want = 'KeyCredentialLink' }
    ) {
        $object = Get-TargetFixture -Class @('top', $On) -Ace @(
            Get-AceFixture -Type 'Deny' -Mask $Mask -ObjectType $script:guid[$Deny]
            Get-AceFixture -Mask $Mask -ObjectType $script:guid[$Allow])

        @((Get-Control -Object @($object)).Control) -join ',' | Should -BeExactly $Want
    }

    It 'lets an inherited deny on a property set cancel the write of a member of it below' {
        $object = Get-TargetFixture -Class @('top', 'domainDNS') -Ace @(
            Get-AceFixture -Type 'Deny' -Mask 0x20 -Inherits $true `
                -ObjectType $script:guid['Membership']
            Get-AceFixture -Mask 0x20 -Inherits $true -ObjectType $script:guid['Member'])

        @(Get-Control -Object @($object)).Count | Should -Be 0
    }

    It 'does not let a deny typed with the class of the root cancel an inherited write of all' {
        $object = Get-TargetFixture -Class @('top', 'domainDNS') -Ace @(
            Get-AceFixture -Type 'Deny' -Mask 0x20 -Inherits $true `
                -ObjectType (Get-ClassGuid 'domainDNS')
            Get-AceFixture -Mask 0x20 -Inherits $true)

        @((Get-Control -Object @($object)).Control) | Should -Be @('GenericWrite')
    }

    It 'takes a write scoped to the class <Type> on <On>, inherited by <To>, for <Want>' -ForEach @(
        @{ Type = 'group'; On = 'domainDNS'; To = 'all'; Want = 'GenericWrite' }
        @{ Type = 'user'; On = 'domainDNS'; To = 'user'; Want = 'GenericWrite' }
        @{ Type = 'computer'; On = 'organizationalUnit'; To = 'all'; Want = 'GenericWrite' }
        @{ Type = 'site'; On = 'configuration'; To = 'all'; Want = 'GenericWrite' }
        @{ Type = 'group'; On = 'domainDNS'; To = 'user'; Want = $null }
        @{ Type = 'group'; On = 'domainDNS'; To = 'all'; Want = $null; Inherits = $false }
        @{ Type = 'site'; On = 'domainDNS'; To = 'all'; Want = $null }
        @{ Type = 'contact'; On = 'domainDNS'; To = 'all'; Want = $null }
    ) {
        $ace = Get-AceFixture -Mask 0x20 -ObjectType (Get-ClassGuid $Type) `
            -InheritedObjectType (Get-ClassGuid $To) -Inherits ($Inherits -ne $false)

        $rows = Get-Control -Object @(Get-TargetFixture -Class @('top', $On) -Ace @($ace))

        @($rows.Control) -join ',' | Should -BeExactly ([string]$Want)
    }

    It 'reports nothing for mask <Mask> with object type <Type> on <On>' -ForEach @(
        @{ Mask = 0x1; Type = ''; On = 'organizationalUnit' }
        @{ Mask = 0x1; Type = ''; On = 'user' }
        @{ Mask = 0x20; Type = 'Other'; On = 'user' }
        @{ Mask = 0x100; Type = 'Other'; On = 'user' }
        @{ Mask = 0x8; Type = 'Other'; On = 'group' }
        @{ Mask = 0x20; Type = 'Membership'; On = 'user' }
        @{ Mask = 0x20; Type = 'Member'; On = 'computer' }
        @{ Mask = 0x8; Type = 'Member'; On = 'secret' }
        @{ Mask = 0x100; Type = 'Reset'; On = 'group' }
        @{ Mask = 0x20; Type = 'KeyCred'; On = 'group' }
        @{ Mask = 0x20; Type = 'Rbcd'; On = 'secret' }
        @{ Mask = 0x20; Type = 'PublicInfo'; On = 'group' }
        @{ Mask = 0x20; Type = 'Spn'; On = 'container' }
        @{ Mask = 0x20; Type = 'AltId'; On = 'group' }
        @{ Mask = 0x20; Type = 'GpLink'; On = 'user' }
        @{ Mask = 0x20; Type = 'GpPath'; On = 'container' }
        @{ Mask = 0x20; Type = 'ManagedBy'; On = 'secret' }
        @{ Mask = 0x10; Type = 'Membership'; On = 'group' }
        @{ Mask = 0x20; Type = 'Restrict'; On = 'group' }
        @{ Mask = 0x10; Type = 'Restrict'; On = 'user' }
        @{ Mask = 0x20094; Type = ''; On = 'user' }
        @{ Mask = 0x10; Type = ''; On = 'user' }
        @{ Mask = 0x10000; Type = ''; On = 'user' }
        @{ Mask = 0x10; Type = 'Other'; On = 'pKICertificateTemplate' }
        @{ Mask = 0x100; Type = 'Other'; On = 'pKICertificateTemplate' }
        @{ Mask = 0x130; Type = 'Enroll'; On = 'pKICertificateTemplate' }
        @{ Mask = 0x20; Type = 'Enroll'; On = 'pKICertificateTemplate' }
        @{ Mask = 0x130; Type = 'AutoEnroll'; On = 'pKICertificateTemplate' }
        @{ Mask = 0x20; Type = 'AutoEnroll'; On = 'pKICertificateTemplate' }
    ) {
        $objectType = ''
        if ($Type) { $objectType = $script:guid[$Type] }
        $ace = Get-AceFixture -Mask $Mask -ObjectType $objectType
        $object = Get-TargetFixture -Class @('top', $On) -Ace @($ace)

        @(Get-Control -Object @($object)).Count | Should -Be 0
    }

    # Exchange sets the first entry on the domain, and every object inherits it.
    It 'reports nothing for mask <Mask> limited to <Type> on <On>' -ForEach @(
        foreach ($on in 'group', 'secret', 'container', 'domainDNS', 'computer') {
            @{ Mask = 0xF01FF; Type = 'DynamicList'; On = $on }
        }
        @{ Mask = 0x10000000; Type = 'DynamicList'; On = 'group' }
        @{ Mask = 0x40000000; Type = 'DynamicList'; On = 'group' }
        @{ Mask = 0x40000; Type = 'Member'; On = 'group' }
        @{ Mask = 0x80000; Type = 'Other'; On = 'user' }
        @{ Mask = 0x7; Type = 'DeviceList'; On = 'container' }
        @{ Mask = 0x3; Type = 'Device'; On = 'domainDNS' }
        @{ Mask = 0x3; Type = 'PublicFolder'; On = 'container' }
    ) {
        $ace = Get-AceFixture -Mask $Mask -ObjectType $script:guid[$Type] -Inherits $true
        $object = Get-TargetFixture -Class @('top', $On) -Ace @($ace)

        @(Get-Control -Object @($object)).Count | Should -Be 0
    }

    It 'reports <Want> for mask <Mask> limited to the class <Class> on <On>' -ForEach @(
        @{ Mask = 0xF01FF; Class = 'group'; On = 'group'; Want = 'GenericAll' }
        @{ Mask = 0x40000; Class = 'user'; On = 'user'; Want = 'WriteDacl' }
        @{ Mask = 0x80000; Class = 'user'; On = 'domainDNS'; Want = 'WriteOwner' }
    ) {
        $ace = Get-AceFixture -Mask $Mask -ObjectType (Get-ClassGuid $Class) -Inherits $true
        $object = Get-TargetFixture -Class @('top', $On) -Ace @($ace)

        @((Get-Control -Object @($object)).Control) | Should -Be @($Want)
    }

    It 'reports the right on the attribute or extended right that full control is limited to' {
        $object = @(
            Get-TargetFixture -Class @('top', 'group') -Ace @(
                Get-AceFixture -Mask 0xF01FF -ObjectType $script:guid.Member)
            Get-TargetFixture -Ace @(
                Get-AceFixture -Mask 0xF01FF -ObjectType $script:guid.Reset)
        )

        @((Get-Control -Object $object).Control) | Should -Be @('WriteMember', 'ResetPassword')
    }

    It 'skips trusted trustees, not the Enterprise Admins group of another forest' {
        $object = Get-TargetFixture -Ace @(
            Get-AceFixture -Mask 0x40000 -Sid 'S-1-5-18'
            Get-AceFixture -Mask 0x40000 -Sid 'S-1-5-21-9-9-9-519'
            Get-AceFixture -Mask 0x40000 -Sid 'S-1-5-21-7-8-9-519'
        )

        $rows = Get-Control -Object @($object) -Trusted @(
            'S-1-5-18', 'S-1-5-21-1-2-3-512', 'S-1-5-21-7-8-9-519')

        @($rows.Sid) -join ',' | Should -BeExactly 'S-1-5-21-9-9-9-519'
    }

    It 'skips inherit-only entries, allow and deny' {
        $object = Get-TargetFixture -Ace @(
            Get-AceFixture -Type 'Deny' -Mask 0x40000 -InheritOnly $true
            Get-AceFixture -Mask 0x80000 -InheritOnly $true
            Get-AceFixture -Mask 0x40000
        )

        $rows = Get-Control -Object @($object)

        @($rows.Control) -join ',' | Should -BeExactly 'WriteDacl'
    }

    It 'evaluates inherit-only inherited <Want> on domainDNS for <Target>' -ForEach @(
        @{ Mask = 0x40000; Type = ''; Target = 'user'; Want = 'WriteDacl' }
        @{ Mask = 0x10000000; Type = ''; Target = 'user'; Want = 'GenericAll' }
        @{ Mask = 0x100; Type = 'Reset'; Target = 'user'; Want = 'ResetPassword' }
        @{ Mask = 0x20; Type = 'Member'; Target = 'group'; Want = 'WriteMember' }
    ) {
        $objectType = ''
        if ($Type) { $objectType = $script:guid[$Type] }
        $ace = Get-AceFixture -Mask $Mask -ObjectType $objectType -Inherits $true `
            -InheritOnly $true -InheritedObjectType (Get-ClassGuid $Target)
        $object = Get-TargetFixture -Class @('top', 'domainDNS') -Ace @($ace)

        @((Get-Control -Object @($object)).Control) | Should -Be @($Want)
    }

    It 'skips inherit-only inherited <Name> on domainDNS scoped to contact' -ForEach @(
        @{ Name = 'WriteDacl'; Mask = 0x40000 }
        @{ Name = 'GenericAll'; Mask = 0x10000000 }
    ) {
        $ace = Get-AceFixture -Mask $Mask -Inherits $true -InheritOnly $true `
            -InheritedObjectType (Get-ClassGuid 'contact')
        $object = Get-TargetFixture -Class @('top', 'domainDNS') -Ace @($ace)

        @(Get-Control -Object @($object)).Count | Should -Be 0
    }

    It 'does not match WriteProperty on domainDNS GUID as GenericWrite when inherit-only' {
        $ace = Get-AceFixture -Mask 0x20 -ObjectType (Get-ClassGuid 'domainDNS') `
            -Inherits $true -InheritOnly $true -InheritedObjectType (Get-ClassGuid 'user')
        $object = Get-TargetFixture -Class @('top', 'domainDNS') -Ace @($ace)

        @(Get-Control -Object @($object)).Count | Should -Be 0
    }

    It 'evaluates inherit-only inherited allow on <On> for <Target>' -ForEach @(
        @{
            On = 'organizationalUnit'; Target = 'user'; Mask = 0x100
            Type = 'Reset'; Want = 'ResetPassword'
        }
        @{
            On = 'configuration'; Target = 'site'; Mask = 0x20
            Type = 'GpLink'; Want = 'GpLink'
        }
        @{
            On = 'domainDNS'; Target = 'organizationalUnit'; Mask = 0x20
            Type = 'GpLink'; Want = 'GpLink'
        }
        @{
            On = 'organizationalUnit'; Target = 'organizationalUnit'; Mask = 0x20
            Type = 'GpLink'; Want = 'GpLink'
        }
    ) {
        $ace = Get-AceFixture -Mask $Mask -ObjectType $script:guid[$Type] `
            -Inherits $true -InheritOnly $true -InheritedObjectType (Get-ClassGuid $Target)
        $object = Get-TargetFixture -Class @('top', $On) -Ace @($ace)

        @((Get-Control -Object @($object)).Control) | Should -Be @($Want)
    }

    It 'cancels inherit-only inherited allow on domainDNS only with an inheriting deny' -ForEach @(
        @{ Name = 'non-inheriting deny'; Inherits = $false; DeniedTo = ''; Count = 1 }
        @{ Name = 'inheriting deny for all'; Inherits = $true; DeniedTo = ''; Count = 0 }
        @{ Name = 'inheriting deny for user'; Inherits = $true; DeniedTo = 'user'; Count = 0 }
        @{ Name = 'inheriting deny for group'; Inherits = $true; DeniedTo = 'group'; Count = 1 }
    ) {
        $deny = Get-AceFixture -Type 'Deny' -Mask 0x40000 -Inherits $Inherits `
            -InheritOnly $Inherits -InheritedObjectType (Get-ClassGuid $DeniedTo)
        $allow = Get-AceFixture -Mask 0x40000 -Inherits $true -InheritOnly $true `
            -InheritedObjectType (Get-ClassGuid 'user')
        $object = Get-TargetFixture -Class @('top', 'domainDNS') -Ace @($deny, $allow)

        @(Get-Control -Object @($object)).Count | Should -Be $Count
    }

    It 'skips inherit-only allow with Inherits on a leaf user object' {
        $ace = Get-AceFixture -Mask 0x40000 -Inherits $true -InheritOnly $true
        $object = Get-TargetFixture -Class @('top', 'person', 'organizationalPerson', 'user') `
            -Ace @($ace)

        @(Get-Control -Object @($object)).Count | Should -Be 0
    }

    It 'skips inherit-only allow with Inherits on a container object' {
        $ace = Get-AceFixture -Mask 0x40000 -Inherits $true -InheritOnly $true
        $object = Get-TargetFixture -Class @('top', 'container') -Ace @($ace)

        @(Get-Control -Object @($object)).Count | Should -Be 0
    }

    It 'skips inherit-only ResetPassword allow on domainDNS scoped to organizationalUnit' {
        $ace = Get-AceFixture -Mask 0x100 -ObjectType $script:guid.Reset `
            -Inherits $true -InheritOnly $true `
            -InheritedObjectType (Get-ClassGuid 'organizationalUnit')
        $object = Get-TargetFixture -Class @('top', 'domainDNS') -Ace @($ace)

        @(Get-Control -Object @($object)).Count | Should -Be 0
    }

    It 'skips inherit-only Replication allow on domainDNS scoped to user' {
        $ace = Get-AceFixture -Mask 0x100 -ObjectType $script:guid.Replicate `
            -Inherits $true -InheritOnly $true -InheritedObjectType (Get-ClassGuid 'user')
        $object = Get-TargetFixture -Class @('top', 'domainDNS') -Ace @($ace)

        @(Get-Control -Object @($object)).Count | Should -Be 0
    }

    It 'cancels inherit-only class-root GenericWrite on domainDNS with a deny on that class' {
        $groupGuid = Get-ClassGuid 'group'
        $deny = Get-AceFixture -Type 'Deny' -Mask 0x20 -Inherits $true `
            -InheritedObjectType $groupGuid
        $allow = Get-AceFixture -Mask 0x20 -ObjectType $groupGuid `
            -Inherits $true -InheritOnly $true
        $object = Get-TargetFixture -Class @('top', 'domainDNS') -Ace @($deny, $allow)

        @(Get-Control -Object @($object)).Count | Should -Be 0
    }

    It 'cancels empty-scope inherit-only allow only when deny covers all reached classes' -ForEach @(
        @{ Mask = 0x20; TypeKey = 'Member'; Want = 0 }
        @{ Mask = 0x40000; TypeKey = ''; Want = 1 }
    ) {
        $objType = if ($TypeKey) { $script:guid[$TypeKey] } else { '' }
        $deny = Get-AceFixture -Type 'Deny' -Mask $Mask -ObjectType $objType `
            -Inherits $true -InheritOnly $true -InheritedObjectType (Get-ClassGuid 'group')
        $allow = Get-AceFixture -Mask $Mask -ObjectType $objType `
            -Inherits $true -InheritOnly $true
        $object = Get-TargetFixture -Class @('top', 'domainDNS') -Ace @($deny, $allow)

        @(Get-Control -Object @($object)).Count | Should -Be $Want
    }

    It 'cancels empty-scope inherit-only Member allow with a class-wide deny on <DenyClass> only' -ForEach @(
        @{ DenyClass = 'group'; Want = 0 }
        @{ DenyClass = 'user'; Want = 1 }
    ) {
        $denyGuid = Get-ClassGuid $DenyClass
        $deny = Get-AceFixture -Type 'Deny' -Mask 0x20 -ObjectType $denyGuid `
            -Inherits $true -InheritOnly $true -InheritedObjectType $denyGuid
        $allow = Get-AceFixture -Mask 0x20 -ObjectType $script:guid.Member `
            -Inherits $true -InheritOnly $true
        $object = Get-TargetFixture -Class @('top', 'domainDNS') -Ace @($deny, $allow)

        @(Get-Control -Object @($object)).Count | Should -Be $Want
    }

    It 'keeps the inherited flag of the entry' {
        $object = Get-TargetFixture -Ace @(Get-AceFixture -Mask 0x40000 -IsInherited $true)

        (Get-Control -Object @($object))[0].IsInherited | Should -Be $true
    }

    It 'ignores entries of another type' {
        $object = Get-TargetFixture -Ace @(Get-AceFixture -Type 'Other' -Mask 0x40000)

        @(Get-Control -Object @($object)).Count | Should -Be 0
    }

    It 'lets an earlier deny of <Name> cancel the right' -ForEach @(
        @{ Name = 'the same trustee'; Sid = 'S-1-5-21-1-2-3-1105' }
        @{ Name = 'Everyone'; Sid = 'S-1-1-0' }
        @{ Name = 'Authenticated Users'; Sid = 'S-1-5-11' }
    ) {
        $object = Get-TargetFixture -Class @('top', 'group') -Ace @(
            Get-AceFixture -Type 'Deny' -Mask 0x20 -ObjectType $script:guid.Member -Sid $Sid
            Get-AceFixture -Mask 0x20 -ObjectType $script:guid.Member
        )

        @(Get-Control -Object @($object)).Count | Should -Be 0
    }

    It 'keeps the right when the deny is <Name>' -ForEach @(
        @{
            Name = 'for another trustee'; Sid = 'S-1-5-21-1-2-3-1106'; Mask = 0x20; Type = 'Member'
            After = $false
        }
        @{ Name = 'after the allow'; Sid = 'S-1-1-0'; Mask = 0x20; Type = 'Member'; After = $true }
        @{
            Name = 'for another object type'; Sid = 'S-1-1-0'; Mask = 0x20; Type = 'Other'
            After = $false
        }
        @{ Name = 'for other bits'; Sid = 'S-1-1-0'; Mask = 0x10; Type = 'Member'; After = $false }
    ) {
        $deny = Get-AceFixture -Type 'Deny' -Mask $Mask -ObjectType $script:guid[$Type] -Sid $Sid
        $allow = Get-AceFixture -Mask 0x20 -ObjectType $script:guid.Member
        $ace = @($deny, $allow)
        if ($After) { $ace = @($allow, $deny) }
        $object = Get-TargetFixture -Class @('top', 'group') -Ace $ace

        @((Get-Control -Object @($object)).Control) -join ',' | Should -BeExactly 'WriteMember'
    }

    It 'lets a deny without object type cancel a right on one attribute' {
        $object = Get-TargetFixture -Class @('top', 'group') -Ace @(
            Get-AceFixture -Type 'Deny' -Mask 0x20 -Sid 'S-1-1-0'
            Get-AceFixture -Mask 0x20 -ObjectType $script:guid.Member
        )

        @(Get-Control -Object @($object)).Count | Should -Be 0
    }

    It 'does not let a deny of <Deny> cancel a right of <Allow>, not all in it' -ForEach @(
        @{ Deny = 'S-1-5-11'; Allow = 'S-1-1-0' }
        @{ Deny = 'S-1-5-11'; Allow = 'S-1-5-7' }
        @{ Deny = 'S-1-5-11'; Allow = 'S-1-5-2' }
        @{ Deny = 'S-1-5-11'; Allow = 'S-1-5-32-546' }
        @{ Deny = 'S-1-5-11'; Allow = 'S-1-5-32-554' }
        @{ Deny = 'S-1-5-11'; Allow = 'S-1-5-21-1-2-3-501' }
        @{ Deny = 'S-1-5-11'; Allow = 'S-1-5-21-1-2-3-514' }
        @{ Deny = 'S-1-1-0'; Allow = 'S-1-5-7' }
        @{ Deny = 'S-1-1-0'; Allow = 'S-1-5-2' }
        @{ Deny = 'S-1-1-0'; Allow = 'S-1-5-32-554' }
    ) {
        $object = Get-TargetFixture -Ace @(
            Get-AceFixture -Type 'Deny' -Mask 0x40000 -Sid $Deny
            Get-AceFixture -Mask 0x40000 -Sid $Allow
        )

        @((Get-Control -Object @($object)).Sid) | Should -Be @($Allow)
    }

    It 'lets a deny of <Deny> cancel the right of <Allow>' -ForEach @(
        @{ Deny = 'S-1-1-0'; Allow = 'S-1-5-11' }
        @{ Deny = 'S-1-1-0'; Allow = 'S-1-5-21-1-2-3-501' }
        @{ Deny = 'S-1-5-7'; Allow = 'S-1-5-7' }
        @{ Deny = 'S-1-5-11'; Allow = 'S-1-5-21-1-2-3-1501' }
    ) {
        $object = Get-TargetFixture -Ace @(
            Get-AceFixture -Type 'Deny' -Mask 0x40000 -Sid $Deny
            Get-AceFixture -Mask 0x40000 -Sid $Allow
        )

        @(Get-Control -Object @($object)).Count | Should -Be 0
    }

    It 'takes a property write on the class of the object, <On>, for a write of all' -ForEach @(
        @{ On = 'user'; Guid = 'bf967aba-0de6-11d0-a285-00aa003049e2' }
        @{ On = 'computer'; Guid = 'bf967a86-0de6-11d0-a285-00aa003049e2' }
        @{ On = 'group'; Guid = 'bf967a9c-0de6-11d0-a285-00aa003049e2' }
        @{ On = 'groupPolicyContainer'; Guid = 'f30e3bc2-9ff0-11d1-b603-0000f80367c1' }
        @{ On = 'msDFSR-Subscriber'; Guid = 'e11505d7-92c4-43e7-bf5c-295832ffc896' }
    ) {
        $object = Get-TargetFixture -Class @('top', $On) -Ace @(
            Get-AceFixture -Mask 0x20 -ObjectType $Guid)

        @((Get-Control -Object @($object)).Control) | Should -Be @('GenericWrite')
    }

    It 'does not take the GUID of a class for the whole object when <Name>' -ForEach @(
        @{ Name = 'it is a parent class'; Mask = 0x20; Class = @('top', 'user', 'computer') }
        @{ Name = 'the right is a validated write'; Mask = 0x8; Class = @('top', 'user') }
        @{ Name = 'the right is a control access right'; Mask = 0x100; Class = @('top', 'user') }
    ) {
        $object = Get-TargetFixture -Class $Class -Ace @(
            Get-AceFixture -Mask $Mask -ObjectType 'bf967aba-0de6-11d0-a285-00aa003049e2')

        @(Get-Control -Object @($object)).Count | Should -Be 0
    }

    It 'lets a deny on the class cancel a property write (<Want> row left for <Name>)' -ForEach @(
        @{ Name = 'a write of one attribute'; Want = 0; Class = 'group'; Mask = 0x20 }
        @{ Name = 'the class of the objects below'; Want = 0; Class = 'organizationalUnit'; Mask = 0x20 }
        @{ Name = 'a validated write'; Want = 1; Class = 'group'; Mask = 0x8 }
    ) {
        $object = Get-TargetFixture -Class @('top', $Class) -Ace @(
            Get-AceFixture -Type 'Deny' -Mask $Mask -Inherits $true -ObjectType (
                'bf967a9c-0de6-11d0-a285-00aa003049e2')
            Get-AceFixture -Mask $Mask -ObjectType $script:guid.Member -Inherits $true
        )

        @(Get-Control -Object @($object)).Count | Should -Be $Want
    }

    It 'carries the display name that a caller gave the object' {
        $object = Get-TargetFixture -Owner 'S-1-5-21-1-2-3-1107' -Ace @(
            Get-AceFixture -Mask 0x40000)
        $object | Add-Member -NotePropertyName DisplayName -NotePropertyValue 'Shown'

        @((Get-Control -Object @($object)).DisplayName) | Should -Be @('Shown', 'Shown')
    }

    It 'needs the deny to cover every granted bit of the rule' {
        $object = Get-TargetFixture -Ace @(
            Get-AceFixture -Type 'Deny' -Mask 0x10000000 -Sid 'S-1-1-0'
            Get-AceFixture -Mask 0x50000000
        )

        @((Get-Control -Object @($object)).Control) -join ',' | Should -BeExactly 'GenericWrite'
    }

    It 'keeps full control when a deny covers only part of it' {
        $object = Get-TargetFixture -Ace @(
            Get-AceFixture -Type 'Deny' -Mask 0x40000 -Sid 'S-1-1-0'
            Get-AceFixture -Mask 0xF01FF
        )

        @((Get-Control -Object @($object)).Control) -join ',' | Should -BeExactly 'GenericAll'
    }

    It 'reports the next right of an entry when a deny cancels the first one' {
        $object = Get-TargetFixture -Ace @(
            Get-AceFixture -Type 'Deny' -Mask 0x40000 -Sid 'S-1-1-0'
            Get-AceFixture -Mask 0xC0000
        )

        @((Get-Control -Object @($object)).Control) -join ',' | Should -BeExactly 'WriteOwner'
    }

    It 'reports an untrusted owner as a level 1 Owner row before the DACL rows' {
        $ace = Get-AceFixture -Mask 0x40000
        $object = Get-TargetFixture -Owner 'S-1-5-21-1-2-3-1107' -Ace @($ace)

        $rows = Get-Control -Object @($object)

        @($rows.Control) -join ',' | Should -BeExactly 'Owner,WriteDacl'
        $rows[0].Sid | Should -BeExactly 'S-1-5-21-1-2-3-1107'
        $rows[0].Level | Should -Be 1
        $rows[0].IsInherited | Should -Be $false
        $rows[0].DistinguishedName | Should -BeExactly 'CN=target,DC=x'
        $rows[0].Name | Should -BeExactly 'target'
    }

    It 'reports no Owner row for a trusted or missing owner' -ForEach @(
        @{ Owner = 'S-1-5-21-1-2-3-512' }
        @{ Owner = '' }
    ) {
        $object = Get-TargetFixture -Owner $Owner -Ace @()

        @(Get-Control -Object @($object)).Count | Should -Be 0
    }

    It 'reports the rows of every object, one row per entry' {
        $firstAce = @(Get-AceFixture -Mask 0x40000; Get-AceFixture -Mask 0x80000)
        $first = Get-TargetFixture -Name 'one' -Ace $firstAce
        $secondAce = @(Get-AceFixture -Mask 0x40000 -Sid 'S-1-5-21-1-2-3-1106')
        $second = Get-TargetFixture -Name 'two' -Ace $secondAce

        $rows = Get-Control -Object @($first, $second)

        @($rows | ForEach-Object { "$($_.Name):$($_.Control):$($_.Sid)" }) -join ';' |
            Should -BeExactly ('one:WriteDacl:S-1-5-21-1-2-3-1105;' +
                'one:WriteOwner:S-1-5-21-1-2-3-1105;two:WriteDacl:S-1-5-21-1-2-3-1106')
    }

    It 'does not run the rules for an entry that holds none of the single rule bits' {
        Mock Select-MtAnssiAdAceControl -ModuleName Maester -MockWith { }
        $object = Get-TargetFixture -Ace @(
            Get-AceFixture -Mask 0x20094
            Get-AceFixture -Mask 0x10000
            Get-AceFixture -Mask 0x40000
        )

        $null = Get-Control -Object @($object)

        Should -Invoke Select-MtAnssiAdAceControl -ModuleName Maester -Times 1 -Exactly
        Should -Invoke Select-MtAnssiAdAceControl -ModuleName Maester -Times 1 -Exactly `
            -ParameterFilter { $Ace.Mask -eq 0x40000 }
    }

    It 'returns nothing for no objects' {
        @(Get-Control -Object @()).Count | Should -Be 0
    }

    It 'throws for an object whose DACL was not read' {
        $object = Get-TargetFixture
        $object.Ace = $null

        { Get-Control -Object @($object) } | Should -Throw '*CN=target,DC=x*not read*'
    }

    It 'judges the entries of an object that is only partly assessed' {
        $object = Get-TargetFixture -Class @('top', 'contosoThing') -Ace @(
            Get-AceFixture -Mask 0x20 -ObjectType $script:guid.Other
            Get-AceFixture -Mask 0x40000
        )
        $object | Add-Member -NotePropertyName Problem -NotePropertyValue 'Unknown class.'

        @((Get-Control -Object @($object)).Control) | Should -Be @('WriteDacl')
    }

    It 'reports the rights of a custom rule table instead of the default one' {
        $rule = @(Get-RuleFixture -Control 'Custom' -Mask 0x100)
        $object = Get-TargetFixture -Ace @(
            Get-AceFixture -Mask 0x100
            Get-AceFixture -Mask 0x40000
        )

        $rows = Get-Control -Object @($object) -Rule $rule

        @($rows.Control) | Should -Be @('Custom')
    }

    It 'finds a right that only a rule of several bits describes, <Name>' -ForEach @(
        @{ Name = 'alone in the table'; Other = @() }
        @{ Name = 'next to a rule of one other bit'; Other = @(0x100) }
        @{ Name = 'next to a rule of one shared bit'; Other = @(0x20) }
    ) {
        $rule = @(Get-RuleFixture -Control 'ReadWrite' -Mask 0x30) +
        @($Other | ForEach-Object { Get-RuleFixture -Control 'Other' -Mask $_ })
        $object = Get-TargetFixture -Ace @(
            Get-AceFixture -Mask 0x30
            Get-AceFixture -Mask 0x10
        )

        $rows = Get-Control -Object @($object) -Rule $rule

        @($rows.Control) | Should -Be @('ReadWrite')
    }

    It 'still reports an untrusted owner with a custom rule table' {
        $object = Get-TargetFixture -Owner 'S-1-5-21-1-2-3-1105'
        $rule = @(Get-RuleFixture -Control 'Custom' -Mask 0x100)

        $rows = Get-Control -Object @($object) -Rule $rule

        @($rows.Control) | Should -Be @('Owner')
    }

    It 'uses the default rule table when none or an empty one is given' -ForEach @(
        @{ Rule = $null }
        @{ Rule = @() }
    ) {
        $object = Get-TargetFixture -Ace @(Get-AceFixture -Mask 0x40000)

        $rows = Get-Control -Object @($object) -Rule $Rule

        @($rows.Control) | Should -Be @('WriteDacl')
    }

    It 'reports <Want> (level <Level>) for WriteProperty on <Attr> on <On>' -ForEach @(
        @{
            Attr = 'userAccountControl'; Guid = 'bf967a68-0de6-11d0-a285-00aa003049e2'
            On = 'user'; Want = 'WriteUserAccountControl'; Level = 1
        }
        @{
            Attr = 'userAccountControl'; Guid = 'bf967a68-0de6-11d0-a285-00aa003049e2'
            On = 'computer'; Want = 'WriteUserAccountControl'; Level = 1
        }
        @{
            Attr = 'scriptPath'; Guid = 'bf9679a8-0de6-11d0-a285-00aa003049e2'
            On = 'user'; Want = 'WriteScriptPath'; Level = 2
        }
        @{
            Attr = 'scriptPath'; Guid = 'bf9679a8-0de6-11d0-a285-00aa003049e2'
            On = 'computer'; Want = 'WriteScriptPath'; Level = 2
        }
        @{
            Attr = 'userPrincipalName'; Guid = '28630ebb-41d5-11d1-a9c1-0000f80367c1'
            On = 'user'; Want = 'WriteUserPrincipalName'; Level = 2
        }
        @{
            Attr = 'userPrincipalName'; Guid = '28630ebb-41d5-11d1-a9c1-0000f80367c1'
            On = 'computer'; Want = 'WriteUserPrincipalName'; Level = 2
        }
    ) {
        $ace = Get-AceFixture -Mask 0x20 -ObjectType $Guid
        $object = Get-TargetFixture -Class @('top', $On) -Ace @($ace)

        $rows = Get-Control -Object @($object)

        $rows.Count | Should -Be 1
        $rows[0].Control | Should -BeExactly $Want
        $rows[0].Level | Should -Be $Level
    }

    It 'does not report lockoutTime WriteProperty as WriteUserPrincipalName' {
        $ace = Get-AceFixture -Mask 0x20 -ObjectType '28630ebf-41d5-11d1-a9c1-0000f80367c1'
        $object = Get-TargetFixture -Class @('top', 'user') -Ace @($ace)

        $rows = Get-Control -Object @($object)

        $rows.Count | Should -Be 0
    }

    It 'lets a property-set deny on <SetName> cancel <Control>' -ForEach @(
        @{
            Control = 'WriteUserAccountControl'
            AttrGuid = 'bf967a68-0de6-11d0-a285-00aa003049e2'
            SetName = 'User-Account-Restrictions'
            SetGuid = '4c164200-20c0-11d0-a768-00aa006e0529'
        }
        @{
            Control = 'WriteScriptPath'
            AttrGuid = 'bf9679a8-0de6-11d0-a285-00aa003049e2'
            SetName = 'User-Logon'
            SetGuid = '5f202010-79a5-11d0-9020-00c04fc2d4cf'
        }
        @{
            Control = 'WriteUserPrincipalName'
            AttrGuid = '28630ebb-41d5-11d1-a9c1-0000f80367c1'
            SetName = 'Public-Information'
            SetGuid = 'e48d0154-bcf8-11d1-8702-00c04fb96050'
        }
    ) {
        $deny = Get-AceFixture -Type 'Deny' -Mask 0x20 -ObjectType $SetGuid
        $allow = Get-AceFixture -Type 'Allow' -Mask 0x20 -ObjectType $AttrGuid
        $object = Get-TargetFixture -Class @('top', 'user') -Ace @($deny, $allow)

        $rows = Get-Control -Object @($object)

        $rows.Count | Should -Be 0
    }

    It 'does not let a property-set deny on User-Logon cancel WriteUserPrincipalName' {
        $deny = Get-AceFixture -Type 'Deny' -Mask 0x20 `
            -ObjectType '5f202010-79a5-11d0-9020-00c04fc2d4cf'
        $allow = Get-AceFixture -Type 'Allow' -Mask 0x20 `
            -ObjectType '28630ebb-41d5-11d1-a9c1-0000f80367c1'
        $object = Get-TargetFixture -Class @('top', 'user') -Ace @($deny, $allow)

        $rows = Get-Control -Object @($object)

        $rows.Count | Should -Be 1
        $rows[0].Control | Should -BeExactly 'WriteUserPrincipalName'
    }

    It 'reports WriteScriptPath for a WriteProperty allow on the User-Logon set on <On>' -ForEach @(
        @{ On = 'user' }
        @{ On = 'computer' }
    ) {
        $ace = Get-AceFixture -Mask 0x20 `
            -ObjectType '5f202010-79a5-11d0-9020-00c04fc2d4cf'
        $object = Get-TargetFixture -Class @('top', $On) -Ace @($ace)

        $rows = Get-Control -Object @($object)

        $rows.Count | Should -Be 1
        $rows[0].Control | Should -BeExactly 'WriteScriptPath'
        $rows[0].Level | Should -Be 2
    }

    It 'lets a deny on scriptPath cancel a User-Logon set allow for WriteScriptPath' {
        $deny = Get-AceFixture -Type 'Deny' -Mask 0x20 `
            -ObjectType 'bf9679a8-0de6-11d0-a285-00aa003049e2'
        $allow = Get-AceFixture -Type 'Allow' -Mask 0x20 `
            -ObjectType '5f202010-79a5-11d0-9020-00c04fc2d4cf'
        $object = Get-TargetFixture -Class @('top', 'user') -Ace @($deny, $allow)

        $rows = Get-Control -Object @($object)

        $rows.Count | Should -Be 0
    }

    It 'does not let a deny on profilePath cancel a User-Logon set allow for WriteScriptPath' {
        $deny = Get-AceFixture -Type 'Deny' -Mask 0x20 `
            -ObjectType 'bf967a05-0de6-11d0-a285-00aa003049e2'
        $allow = Get-AceFixture -Type 'Allow' -Mask 0x20 `
            -ObjectType '5f202010-79a5-11d0-9020-00c04fc2d4cf'
        $object = Get-TargetFixture -Class @('top', 'user') -Ace @($deny, $allow)

        $rows = Get-Control -Object @($object)

        $rows.Count | Should -Be 1
        $rows[0].Control | Should -BeExactly 'WriteScriptPath'
    }

    It 'does not report <Attr> WriteProperty on group objects' -ForEach @(
        @{ Attr = 'userAccountControl'; Guid = 'bf967a68-0de6-11d0-a285-00aa003049e2' }
        @{ Attr = 'scriptPath'; Guid = 'bf9679a8-0de6-11d0-a285-00aa003049e2' }
        @{ Attr = 'userPrincipalName'; Guid = '28630ebb-41d5-11d1-a9c1-0000f80367c1' }
        @{ Attr = 'User-Logon set'; Guid = '5f202010-79a5-11d0-9020-00c04fc2d4cf' }
    ) {
        $ace = Get-AceFixture -Mask 0x20 -ObjectType $Guid
        $object = Get-TargetFixture -Class @('top', 'group') -Ace @($ace)

        $rows = Get-Control -Object @($object)

        $rows.Count | Should -Be 0
    }
}
