BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPermissionFixture.ps1"

    Import-AnssiPackFile -Path "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.101.ps1"

    function Test-MtAnssiAdDmsaPermission {
        InModuleScope Maester { Test-MtAnssiAdDmsaPermission }
    }

    $script:schemaDn = "CN=Schema,$script:configuration"
    $script:classGuid = '0feb936f-47b3-49f2-9386-1dedc2c23765'
    $script:linkGuid = '11111111-1111-1111-1111-111111111111'
    $script:stateGuid = '22222222-2222-2222-2222-222222222222'
    $script:userGuid = 'bf967aba-0de6-11d0-a285-00aa003049e2'
    $script:helpdesk = "OU=Helpdesk,$script:root"
    $script:dmsa = "CN=app1,CN=Managed Service Accounts,$script:root"

    function Get-SchemaClass {
        param([string] $Name, [string] $Sub = 'top', [string[]] $Poss = @(), [string] $Guid)
        $attribute = @{
            lDAPDisplayName = @($Name); subClassOf = @($Sub); possSuperiors = $Poss
            systemPossSuperiors = @(); objectClassCategory = @('1')
        }
        if ($Guid) { $attribute['schemaIDGUID'] = @(, ([guid]$Guid).ToByteArray()) }
        Get-DirectoryObject -Dn "CN=$Name,$script:schemaDn" -Class 'classSchema' -NoDescriptor `
            -Attribute $attribute
    }

    function Get-SchemaAttribute {
        param([string] $Name, [string] $Guid)
        Get-DirectoryObject -Dn "CN=$Name,$script:schemaDn" -Class 'attributeSchema' `
            -NoDescriptor -Attribute @{
            lDAPDisplayName = @($Name); schemaIDGUID = @(, ([guid]$Guid).ToByteArray())
        }
    }

    function Get-SchemaPart {
        param([switch] $NoClass, [switch] $NoLink, [switch] $Hide, [switch] $NoGuid)
        Get-SchemaClass -Name 'top'
        Get-SchemaClass -Name 'computer' -Poss 'container', 'organizationalUnit'
        Get-SchemaClass -Name 'msDS-GroupManagedServiceAccount' -Sub 'computer' -Poss 'domainDNS'
        if (-not $NoClass) {
            $guid = if ($NoGuid) { '' } else { $script:classGuid }
            Get-SchemaClass -Name 'msDS-DelegatedManagedServiceAccount' `
                -Sub 'msDS-GroupManagedServiceAccount' -Guid $guid
        }
        if (-not $NoLink) {
            Get-SchemaAttribute -Name 'msDS-ManagedAccountPrecededByLink' -Guid $script:linkGuid
        }
        Get-SchemaAttribute -Name 'msDS-DelegatedMSAState' -Guid $script:stateGuid
        if ($Hide) {
            Get-DirectoryObject -Dn "CN=Odd,$script:schemaDn" -Class $null -NoDescriptor
        }
    }

    # On: the object that gets Ace (a DN). Owner: its owner. Hidden: how many objects come back
    # without a class from the search for them.
    function Use-Dmsa {
        param([hashtable[]] $Ace = @(), [string] $On = $script:helpdesk, [string] $Owner,
            [hashtable] $Privileged = @{}, [object[]] $Schema = @(Get-SchemaPart),
            [switch] $NoDmsa, [switch] $NoDescriptor, [int] $Hidden = 0, [hashtable] $State = @{},
            [string] $System = 'Windows Server 2025 Datacenter', [hashtable[]] $Below = @())
        $dc = Get-FixtureController -Name 'DC1' -Rid '1001'
        Add-Member -InputObject $dc.Computer -NotePropertyName OperatingSystem `
            -NotePropertyValue $System -Force
        if (-not $Privileged.ContainsKey('Computer')) {
            $Privileged.Computer = @((Get-FixtureObject -Name 'PC1' -Rid '1200' -Extra @{
                        PrimaryGroupId = 515; UserAccountControl = 4096 }), $dc.Computer)
        }
        if (-not $State.ContainsKey('DomainControllers')) {
            $State = $State.Clone()
            $State.DomainControllers = @($dc.Entry)
        }
        $item = [ordered]@{
            $script:root = 'domainDNS'; $script:helpdesk = 'organizationalUnit'
            "CN=Managed Service Accounts,$script:root" = 'container'
        }
        if (-not $NoDmsa) { $item[$script:dmsa] = 'msDS-DelegatedManagedServiceAccount' }
        $object = foreach ($dn in $item.Keys) {
            $option = @{}
            if ($dn -eq $On) {
                if ($Owner) { $option.Owner = $Owner }
                if ($NoDescriptor) { $option.NoDescriptor = $true }
            }
            $default = if ($item[$dn] -like 'msDS-*') { 'computer' }
            Get-DirectoryObject -Dn $dn -Class $item[$dn] -Default $default `
                -Ace @(if ($dn -eq $On) { $Ace } elseif ($dn -ne $script:root -and
                        $dn -ne $script:dmsa) { $Below }) @option
        }
        Use-PermissionAd -Privileged $Privileged -State $State -Object (@($object) + $Schema)
        $script:blind = $Hidden
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter -like '(&(!(objectClass=user))*'
        } -MockWith {
            for ($number = 1; $number -le $script:blind; $number++) {
                [PSCustomObject]@{ DistinguishedName = "CN=h$number"; Attribute = @{} }
            }
        }
    }
}

Describe 'Test-MtAnssiAdDmsaPermission' {
    BeforeEach { Initialize-PrivilegedTest }

    Context 'a default domain' {
        It 'passes, and says how many places and dMSAs it judged' {
            Use-Dmsa

            Test-MtAnssiAdDmsaPermission | Should -Be $true

            Assert-Detail -Result 'on the 4 places where a dMSA can be created and dMSAs' `
                -Severity 'High'
        }

        It 'passes with no dMSA at all' {
            Use-Dmsa -NoDmsa

            Test-MtAnssiAdDmsaPermission | Should -Be $true
        }

        It 'passes, as not applicable, when the schema has no dMSA class' {
            Use-Dmsa -Schema @(Get-SchemaPart -NoClass)

            Test-MtAnssiAdDmsaPermission | Should -Be $true

            Assert-Detail -Result 'Not applicable: the schema has no class'
        }

        It 'trusts the principals of the privileged set' -ForEach @(
            @{ Sid = 'S-1-5-32-544' }
            @{ Sid = 'S-1-5-32-548' }
            @{ Sid = 'S-1-5-18' }
        ) {
            Use-Dmsa -Ace (Get-StrangerAce -Mask 0x1 -Sid $Sid)

            Test-MtAnssiAdDmsaPermission | Should -Be $true
        }
    }

    Context 'severity' {
        It 'is Medium, and says why, when no domain controller runs Windows Server 2025' {
            Use-Dmsa -System 'Windows Server 2022 Standard'

            Test-MtAnssiAdDmsaPermission | Should -Be $true

            Assert-Detail -Severity 'Medium' -Result 'so a dMSA cannot be used yet'
        }

        It 'fails as Medium too, without a claim of a takeover of the domain' {
            Use-Dmsa -System 'Windows Server 2022 Standard' -Ace (Get-StrangerAce -Mask 0x1)

            Test-MtAnssiAdDmsaPermission | Should -Be $false

            Assert-Detail -Severity 'Medium' -Without 'take over the domain|whole domain'
        }

        It 'is High when a domain controller runs Windows Server 2025' {
            Use-Dmsa -Ace (Get-StrangerAce -Mask 0x1)

            Test-MtAnssiAdDmsaPermission | Should -Be $false

            Assert-Detail -Severity 'High' `
                -Result '1 of 1 domain controllers run Windows Server 2025'
        }

        It 'is High when the operating system of the controller was not read' {
            Use-Dmsa -System '' -Ace (Get-StrangerAce -Mask 0x1)

            Test-MtAnssiAdDmsaPermission | Should -Be $false

            Assert-Detail -Severity 'High' -Result 'was not read or is not a known version'
        }

        It 'is High when the domain controllers were not returned' {
            Use-Dmsa -State @{ DomainControllers = $null }

            Test-MtAnssiAdDmsaPermission | Should -Be $true

            Assert-Detail -Severity 'High' -Result 'domain controllers were not returned'
        }
    }

    Context 'an inherit-only entry for the objects below' {
        BeforeAll {
            $script:type = @{
                user                 = 'bf967aba-0de6-11d0-a285-00aa003049e2'
                group                = 'bf967a9c-0de6-11d0-a285-00aa003049e2'
                computer             = 'bf967a86-0de6-11d0-a285-00aa003049e2'
                organizationalUnit   = 'bf967aa5-0de6-11d0-a285-00aa003049e2'
                groupPolicyContainer = 'f30e3bc2-9ff0-11d1-b603-0000f80367c1'
            }
            function Get-InheritOnly {
                param([int] $Mask, [string] $For)
                $ace = @{ Type = 0; Flags = 0xA; Mask = $Mask; Sid = $script:stranger }
                if ($For) {
                    $ace.Type = 5
                    $ace.InheritedObjectType = $script:type[$For]
                }
                $ace
            }
        }

        It 'is not reported for <Right> on <Where> when it is for <Class> objects only' -ForEach @(
            foreach ($on in 'OU=Helpdesk,DC=contoso,DC=com', 'DC=contoso,DC=com') {
                foreach ($right in @(@('GenericAll', 0xF01FF), @('WriteDacl', 0x40000),
                        @('CreateChild', 0x1))) {
                    foreach ($class in 'user', 'group', 'computer') {
                        @{ Where = $on; Right = $right[0]; Mask = $right[1]; Class = $class }
                    }
                }
            }
        ) {
            Use-Dmsa -On $Where -Ace (Get-InheritOnly -Mask $Mask -For $Class)

            Test-MtAnssiAdDmsaPermission | Should -Be $true
        }

        It 'is reported for <Right> on <Where> when it is for <Class>' -ForEach @(
            foreach ($on in 'OU=Helpdesk,DC=contoso,DC=com', 'DC=contoso,DC=com') {
                foreach ($right in @(@('GenericAll', 0xF01FF), @('WriteDacl', 0x40000),
                        @('CreateChild', 0x1))) {
                    foreach ($class in 'organizationalUnit', '') {
                        @{ Where = $on; Right = $right[0]; Mask = $right[1]; Class = $class }
                    }
                }
            }
        ) {
            Use-Dmsa -On $Where -Ace (Get-InheritOnly -Mask $Mask -For $Class)

            Test-MtAnssiAdDmsaPermission | Should -Be $false
        }

        It 'is not reported when it is for group policy containers, which are out of scope' {
            $ace = Get-InheritOnly -Mask 0xF01FF -For 'groupPolicyContainer'
            Use-Dmsa -On $script:root -Ace $ace

            Test-MtAnssiAdDmsaPermission | Should -Be $true
        }

        It 'is not reported on a dMSA, which passes nothing on' {
            Use-Dmsa -On $script:dmsa -Ace (Get-InheritOnly -Mask 0xF01FF)

            Test-MtAnssiAdDmsaPermission | Should -Be $true
        }
    }

    Context 'an entry that many objects inherit' {
        It 'gives one row where it is set, with the number of objects below' {
            $set = Get-StrangerAce -Mask 0x1
            $set.Flags = 0x2
            $copy = Get-StrangerAce -Mask 0x1
            $copy.Flags = 0x12
            Use-Dmsa -On $script:root -Ace $set -Below $copy

            Test-MtAnssiAdDmsaPermission | Should -Be $false

            Assert-Detail -Result (
                '\*\*1 non-privileged permission\(s\) found\*\*[\s\S]*' +
                'inherited by 2 objects below')
        }
    }

    Context 'the right to create a dMSA' {
        It 'fails for the right to create all child objects, and tells what to change' {
            Use-Dmsa -Ace (Get-StrangerAce -Mask 0x1)

            Test-MtAnssiAdDmsaPermission | Should -Be $false

            Assert-Detail -Severity 'High' -Result (
                'What to change[\s\S]*- CreateAnyChild:[\s\S]*OU=Helpdesk[\s\S]*' +
                '\| CreateAnyChild \|')
        }

        It 'fails for the right to create the dMSA class' {
            Use-Dmsa -Ace (Get-StrangerAce -Mask 0x1 -ObjectType $script:classGuid)

            Test-MtAnssiAdDmsaPermission | Should -Be $false

            Assert-Detail -Result '\| CreateDmsa \| High \|'
        }

        It 'does not fail for the right to create another class only' {
            Use-Dmsa -Ace (Get-StrangerAce -Mask 0x1 -ObjectType $script:userGuid)

            Test-MtAnssiAdDmsaPermission | Should -Be $true
        }

        It 'fails on the domain root and on a container too' -ForEach @(
            @{ On = 'DC=contoso,DC=com' }
            @{ On = 'CN=Managed Service Accounts,DC=contoso,DC=com' }
        ) {
            Use-Dmsa -On $On -Ace (Get-StrangerAce -Mask 0x1)

            Test-MtAnssiAdDmsaPermission | Should -Be $false
        }

        It 'does not report a right that a deny entry in front of it takes away' {
            $deny = @{ Type = 1; Flags = 0; Mask = 0x1; Sid = $script:stranger }
            Use-Dmsa -Ace $deny, (Get-StrangerAce -Mask 0x1)

            Test-MtAnssiAdDmsaPermission | Should -Be $true
        }
    }

    Context 'control of the place, or of a dMSA' {
        It 'fails for <Name> on an organizational unit' -ForEach @(
            @{ Name = 'full control'; Mask = 0xF01FF; Right = 'GenericAll' }
            @{ Name = 'WriteDacl'; Mask = 0x40000; Right = 'WriteDacl' }
            @{ Name = 'WriteOwner'; Mask = 0x80000; Right = 'WriteOwner' }
        ) {
            Use-Dmsa -Ace (Get-StrangerAce -Mask $Mask)

            Test-MtAnssiAdDmsaPermission | Should -Be $false

            Assert-Detail -Result "\| $Right \| High \|"
        }

        It 'fails for an owner that is not privileged, on a place and on a dMSA' -ForEach @(
            @{ On = "OU=Helpdesk,DC=contoso,DC=com" }
            @{ On = 'CN=app1,CN=Managed Service Accounts,DC=contoso,DC=com' }
        ) {
            Use-Dmsa -On $On -Owner $script:stranger

            Test-MtAnssiAdDmsaPermission | Should -Be $false

            Assert-Detail -Result '\| Owner \| High \|'
        }

        It 'fails for writing <Name> on a dMSA' -ForEach @(
            @{ Name = 'the link'; Type = '11111111-1111-1111-1111-111111111111'
                Right = 'WriteDmsaLink' }
            @{ Name = 'the state'; Type = '22222222-2222-2222-2222-222222222222'
                Right = 'WriteDmsaState' }
            @{ Name = 'all attributes'; Type = ''; Right = 'GenericWrite' }
        ) {
            $ace = if ($Type) { Get-StrangerAce -Mask 0x20 -ObjectType $Type } else {
                Get-StrangerAce -Mask 0x20 }
            Use-Dmsa -On $script:dmsa -Ace $ace

            Test-MtAnssiAdDmsaPermission | Should -Be $false

            Assert-Detail -Result "\| $Right \| High \|"
        }

        It 'does not fail for writing another attribute of a dMSA' {
            Use-Dmsa -On $script:dmsa -Ace (Get-StrangerAce -Mask 0x20 `
                    -ObjectType 'bf967950-0de6-11d0-a285-00aa003049e2')

            Test-MtAnssiAdDmsaPermission | Should -Be $true
        }

        It 'does not judge writing the link on an organizational unit as a right to the dMSA' {
            Use-Dmsa -Ace (Get-StrangerAce -Mask 0x20 -ObjectType $script:linkGuid)

            Test-MtAnssiAdDmsaPermission | Should -Be $true
        }
    }

    Context 'what was not read' {
        It 'is skipped, and does not call the class absent, when a schema object hides its class' {
            Use-Dmsa -Schema @(Get-SchemaPart -NoClass -Hide)

            Test-MtAnssiAdDmsaPermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'hide their class'
        }

        It 'is skipped when the class has no schemaIDGUID' {
            Use-Dmsa -Schema @(Get-SchemaPart -NoGuid)

            Test-MtAnssiAdDmsaPermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'schemaIDGUID'
        }

        It 'is skipped when the permissions of a place were not returned, with the count' {
            Use-Dmsa -NoDescriptor

            Test-MtAnssiAdDmsaPermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped '1 of 4'
        }

        It 'is skipped, and says what is not judged, when an attribute is missing' {
            Use-Dmsa -Schema @(Get-SchemaPart -NoLink)

            Test-MtAnssiAdDmsaPermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'msDS-ManagedAccountPrecededByLink was not found'
        }

        It 'still fails for a right, and names what is not judged, when an attribute is missing' {
            Use-Dmsa -Schema @(Get-SchemaPart -NoLink) -Ace (Get-StrangerAce -Mask 0x1)

            Test-MtAnssiAdDmsaPermission | Should -Be $false

            Assert-Detail -Result 'msDS-ManagedAccountPrecededByLink was not found'
        }

        It 'is skipped when objects came back without their class' {
            Use-Dmsa -Hidden 2

            Test-MtAnssiAdDmsaPermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped '2 objects that hide their class'
        }

        It 'fails for a right even when objects hide their class' {
            Use-Dmsa -Hidden 2 -Ace (Get-StrangerAce -Mask 0x1)

            Test-MtAnssiAdDmsaPermission | Should -Be $false

            Assert-Detail -Result '2 objects that hide their class'
        }

        It 'is skipped in List Object mode, which can hide a place from the search' {
            Use-Dmsa -State @{ Configuration = [PSCustomObject]@{ DsHeuristics = '001' } }

            Test-MtAnssiAdDmsaPermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'List Object mode is enabled'
        }

        It 'is skipped when the privileged accounts cannot be listed' {
            Use-Dmsa -Privileged @{ User = @() }

            Test-MtAnssiAdDmsaPermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'users'
        }

        It 'is skipped with the error when a search of the permissions fails' {
            Use-Dmsa
            Mock Search-MtAnssiAdObjectSecurity -ModuleName Maester -MockWith { throw 'Down.' }

            Test-MtAnssiAdDmsaPermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'Down\.'
        }

        It 'is skipped with the error when the schema cannot be read' {
            Use-Dmsa
            Mock Read-MtAnssiAdObject -ModuleName Maester -MockWith {
                [PSCustomObject]@{ Row = $null; Hidden = @(); Note = ''; Reason = 'Schema down.' }
            }

            Test-MtAnssiAdDmsaPermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'Schema down\.'
        }
    }
}
