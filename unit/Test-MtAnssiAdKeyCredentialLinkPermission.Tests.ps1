BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPermissionFixture.ps1"

    Import-AnssiPackFile -Path "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.116.ps1"

    function Test-MtAnssiAdKeyCredentialLinkPermission {
        InModuleScope Maester { Test-MtAnssiAdKeyCredentialLinkPermission }
    }

    $script:keyGuid = '5b47d60f-6090-40b2-9f37-2a4de88f3063'
    $script:userGuid = 'bf967aba-0de6-11d0-a285-00aa003049e2'
    $script:groupGuid = 'bf967a9c-0de6-11d0-a285-00aa003049e2'
    $script:ouGuid = 'bf967aa5-0de6-11d0-a285-00aa003049e2'
    $script:containerGuid = 'bf967a8b-0de6-11d0-a285-00aa003049e2'
    $script:builtinGuid = 'bf967a81-0de6-11d0-a285-00aa003049e2'
    $script:lostAndFoundGuid = '52ab8671-5709-11d1-a9c6-0000f80367c1'
    $script:helpdesk = "OU=Helpdesk,$script:root"
    $script:subOu = "OU=Tier1,OU=Helpdesk,$script:root"
    $script:usersCn = "CN=Users,$script:root"

    function Use-KeyCredentialAcl {
        param(
            [hashtable[]] $Ace = @(),
            [string] $On = $script:helpdesk,
            [string] $Owner,
            [hashtable] $Privileged = @{},
            [switch] $NoDescriptor,
            [int] $Hidden = 0,
            [hashtable] $State = @{},
            [hashtable[]] $Below = @(),
            [string] $ContainerDefault,
            [object[]] $ExtraObject = @()
        )
        $dc = Get-FixtureController -Name 'DC1' -Rid '1001'
        $given = $Privileged.Clone()
        if (-not $given.ContainsKey('User')) {
            $given.User = @((Get-FixtureObject -Name 'alice' -Rid '1100'))
        }
        if (-not $given.ContainsKey('Group')) { $given.Group = @(Get-FixtureGroup) }
        if (-not $given.ContainsKey('Member')) {
            $given.Member = @{ 'Domain Admins' = @('alice') }
        }
        if (-not $given.ContainsKey('Computer')) {
            $given.Computer = @($dc.Computer)
        }
        $localState = $State.Clone()
        if (-not $localState.ContainsKey('DomainControllers')) {
            $localState.DomainControllers = @($dc.Entry)
        }
        $containers = [ordered]@{
            $script:root     = 'domainDNS'
            $script:helpdesk = 'organizationalUnit'
            $script:subOu    = 'organizationalUnit'
            $script:usersCn  = 'container'
        }
        $object = @(
            foreach ($dn in $containers.Keys) {
                $option = @{}
                if ($dn -eq $On) {
                    if ($Owner) { $option.Owner = $Owner }
                    if ($NoDescriptor) { $option.NoDescriptor = $true }
                    if ($ContainerDefault) { $option.Default = $ContainerDefault }
                }
                $extra = @(if ($dn -eq $On) { $Ace } elseif ($dn -eq $script:subOu) { $Below })
                Get-DirectoryObject -Dn $dn -Class $containers[$dn] -Ace $extra @option
            }
            $ExtraObject
            Get-DirectoryObject -Dn $dc.Computer.DistinguishedName -Class 'user', 'computer' `
                -Default 'AdminSDHolder' -Ace @(if ($On -eq 'DC1') { $Ace }) `
                -NoDescriptor:($On -eq 'DC1' -and $NoDescriptor)
            foreach ($comp in $given.Computer | Where-Object {
                    $_.DistinguishedName -ne $dc.Computer.DistinguishedName }) {
                $isTarget = $comp.Name -eq $On
                Get-DirectoryObject -Dn $comp.DistinguishedName -Class 'user', 'computer' `
                    -Default 'computer' -Ace @(if ($isTarget) { $Ace }) `
                    -NoDescriptor:($isTarget -and $NoDescriptor)
            }
            foreach ($user in $given.User) {
                $isTarget = $user.Name -eq $On
                Get-DirectoryObject -Dn $user.DistinguishedName -Class 'user' `
                    -Default 'AdminSDHolder' -Ace @(if ($isTarget) { $Ace }) `
                    -NoDescriptor:($isTarget -and $NoDescriptor)
            }
        )
        Use-PermissionAd -Privileged $given -State $localState -Object $object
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

Describe 'Test-MtAnssiAdKeyCredentialLinkPermission' {
    BeforeEach { Initialize-PrivilegedTest }

    Context 'default and safe configurations' {
        It 'passes on default domain with Key Admins and Enterprise Key Admins' {
            $keyAdmins = @{
                Type = 5; Flags = 2; Mask = 0x20; Sid = "$script:domainSid-526"
                ObjectType = $script:keyGuid
            }
            $entKeyAdmins = @{
                Type = 5; Flags = 2; Mask = 0x20; Sid = "$script:rootSid-527"
                ObjectType = $script:keyGuid
            }
            Use-KeyCredentialAcl -On $script:root -Ace $keyAdmins, $entKeyAdmins

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -Be $true

            Assert-Detail -Result 'on the 6 containers and accounts' -Severity 'High'
        }

        It 'passes when GenericWrite on an OU or container is non-inheritable' {
            $nonInheritable = @{ Type = 0; Flags = 0; Mask = 0x40000000; Sid = $script:stranger }
            Use-KeyCredentialAcl -On $script:helpdesk -Ace $nonInheritable

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -Be $true
        }

        It 'passes when KeyCredentialLink ACE on an OU is scoped to group class only' {
            $groupOnly = @{
                Type = 5; Flags = 0xA; Mask = 0x20; Sid = $script:stranger
                ObjectType = $script:keyGuid; InheritedObjectType = $script:groupGuid
            }
            Use-KeyCredentialAcl -On $script:helpdesk -Ace $groupOnly

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -Be $true
        }

        It 'passes when an earlier Deny ACE cancels an untrusted KeyCredentialLink ACE' {
            $deny = @{
                Type = 6; Flags = 2; Mask = 0x20; Sid = 'S-1-1-0'
                ObjectType = $script:keyGuid
            }
            $allow = @{
                Type = 5; Flags = 2; Mask = 0x20; Sid = $script:stranger
                ObjectType = $script:keyGuid
            }
            Use-KeyCredentialAcl -On $script:helpdesk -Ace $deny, $allow

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -Be $true
        }

        It 'passes in a child domain when trustee is member of forest-root Enterprise Admins' {
            $stranger = Get-FixtureObject -Name 'stranger' -Rid '1500'
            $allow = @{
                Type = 5; Flags = 2; Mask = 0x20; Sid = $script:stranger
                ObjectType = $script:keyGuid
            }
            Use-ChildState
            Use-KeyCredentialAcl -On $script:helpdesk -Ace $allow -Privileged @{
                Group    = @(Get-FixtureGroup) + @($stranger)
                MemberOf = @{ stranger = @('CN=Enterprise Admins,CN=Users,DC=root,DC=com') }
            }

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -Be $true
        }

        It 'passes when GenericAll on an OU is inherit-only and scoped to group class only' {
            $groupGenericAll = @{
                Type = 5; Flags = 0xA; Mask = 0x10000000; Sid = $script:stranger
                InheritedObjectType = $script:groupGuid
            }
            Use-KeyCredentialAcl -On $script:helpdesk -Ace $groupGenericAll

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -Be $true
        }

        It 'passes when an ACE on a container has ObjectType set to the OU class GUID' {
            $ouScoped = @{
                Type = 5; Flags = 0; Mask = 0x40000; Sid = $script:stranger
                ObjectType = $script:ouGuid
            }
            Use-KeyCredentialAcl -On $script:usersCn -Ace $ouScoped

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -Be $true
        }

        It 'passes when CN=MicrosoftDNS,CN=System has default DnsAdmins WriteDacl/WriteOwner' {
            $dnsAdminsAce = @{ Type = 0; Flags = 0; Mask = 0xE00BF; Sid = "$script:domainSid-1101" }
            $dnsCn = Get-DirectoryObject -Dn "CN=MicrosoftDNS,CN=System,$script:root" `
                -Class 'container' -Ace @($dnsAdminsAce)
            Use-KeyCredentialAcl -ExtraObject @($dnsCn)

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -Be $true
        }

        It 'passes when KeyCredentialLink on a container is inherit-only for OU class' {
            $ouKey = @{
                Type = 5; Flags = 0xA; Mask = 0x20; Sid = $script:stranger
                ObjectType = $script:keyGuid; InheritedObjectType = $script:ouGuid
            }
            Use-KeyCredentialAcl -On $script:usersCn -Ace $ouKey

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -Be $true
        }

        It 'passes when an ordinary user has default user permissions' {
            $alice = Get-FixtureObject -Name 'alice' -Rid '1100'
            $bob = Get-FixtureObject -Name 'bob' -Rid '1102'
            Use-KeyCredentialAcl -Privileged @{ User = @($alice, $bob) }

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -Be $true
        }

        It 'passes when earlier KeyCredentialLink deny cancels later <Name>' -ForEach @(
            @{ Name = 'GenericWrite (0x40000000)'; Type = 0; Mask = 0x40000000 }
            @{ Name = 'WriteProperty on all (0x20)'; Type = 0; Mask = 0x20 }
        ) {
            $deny = @{
                Type = 6; Flags = 0; Mask = 0x20; Sid = 'S-1-1-0'
                ObjectType = $script:keyGuid
            }
            $allow = @{ Type = $Type; Flags = 0; Mask = $Mask; Sid = $script:stranger }
            Use-KeyCredentialAcl -On 'alice' -Ace $deny, $allow

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -Be $true
        }

        It 'passes when inheritable KeyCredentialLink deny cancels inheritable GenericWrite' {
            $deny = @{
                Type = 6; Flags = 2; Mask = 0x20; Sid = 'S-1-1-0'
                ObjectType = $script:keyGuid
            }
            $allow = @{ Type = 0; Flags = 2; Mask = 0x40000000; Sid = $script:stranger }
            Use-KeyCredentialAcl -On $script:helpdesk -Ace $deny, $allow

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -Be $true
        }

        It 'passes when no-propagate inherit-only grant on OU is scoped to <Name>' -ForEach @(
            @{ Name = 'group class'; TargetGuid = 'bf967a9c-0de6-11d0-a285-00aa003049e2' }
            @{ Name = 'OU class'; TargetGuid = 'bf967aa5-0de6-11d0-a285-00aa003049e2' }
        ) {
            $noProp = @{
                Type = 5; Flags = 0xE; Mask = 0x10000000; Sid = $script:stranger
                InheritedObjectType = $TargetGuid
            }
            Use-KeyCredentialAcl -On $script:helpdesk -Ace $noProp

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -Be $true
        }

        It 'passes when preceding GENERIC_WRITE deny (<Name>) cancels GenericWrite' -ForEach @(
            @{ Name = 'attribute-scoped'; Type = 6
                ObjType = '5b47d60f-6090-40b2-9f37-2a4de88f3063' }
            @{ Name = 'broad'; Type = 1; ObjType = '' }
        ) {
            $deny = @{
                Type = $Type; Flags = 0; Mask = 0x40000000; Sid = 'S-1-1-0'
                ObjectType = $ObjType
            }
            $allow = @{ Type = 0; Flags = 0; Mask = 0x40000000; Sid = $script:stranger }
            Use-KeyCredentialAcl -On 'alice' -Ace $deny, $allow

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -Be $true
        }

        It 'passes when no-propagate KeyCredentialLink deny cancels no-propagate GenericWrite' {
            $deny = @{
                Type = 6; Flags = 0xE; Mask = 0x20; Sid = 'S-1-1-0'
                ObjectType = $script:keyGuid
            }
            $allow = @{ Type = 0; Flags = 0xE; Mask = 0x40000000; Sid = $script:stranger }
            Use-KeyCredentialAcl -On $script:helpdesk -Ace $deny, $allow

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -Be $true
        }
    }

    Context 'findings' {
        It 'fails when untrusted principal has inheritable KeyCredentialLink on domain or OU' {
            $allow = @{
                Type = 5; Flags = 2; Mask = 0x20; Sid = $script:stranger
                ObjectType = $script:keyGuid
            }
            $inherited = @{
                Type = 5; Flags = 0x12; Mask = 0x20; Sid = $script:stranger
                ObjectType = $script:keyGuid
            }
            Use-KeyCredentialAcl -On $script:helpdesk -Ace $allow -Below $inherited

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -Be $false

            Assert-Detail -Result 'KeyCredentialLink[\s\S]*inherited by 1 object below' `
                -Severity 'High'
        }

        It 'fails when untrusted principal has inherit-only KeyCredentialLink on container' {
            $inheritOnly = @{
                Type = 5; Flags = 0xA; Mask = 0x20; Sid = $script:stranger
                ObjectType = $script:keyGuid; InheritedObjectType = $script:userGuid
            }
            Use-KeyCredentialAcl -On $script:usersCn -Ace $inheritOnly

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -Be $false

            Assert-Detail -Result 'KeyCredentialLink' -Severity 'High'
        }

        It 'fails when untrusted principal has <Control> on privileged target' -ForEach @(
            @{ Control = 'GenericWrite'; Mask = 0x40000000 }
            @{ Control = 'GenericAll'; Mask = 0x10000000 }
            @{ Control = 'WriteDacl'; Mask = 0x40000 }
            @{ Control = 'WriteOwner'; Mask = 0x80000 }
        ) {
            $ace = @{ Type = 0; Flags = 0; Mask = $Mask; Sid = $script:stranger }
            Use-KeyCredentialAcl -On 'alice' -Ace $ace

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -Be $false

            Assert-Detail -Result $Control -Severity 'High'
        }

        It 'fails when an untrusted principal owns a container or OU' {
            Use-KeyCredentialAcl -On $script:helpdesk -Owner $script:stranger

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -Be $false

            Assert-Detail -Result 'Owner' -Severity 'High'
        }

        It 'fails when an untrusted principal owns a container with an empty DACL' {
            Use-KeyCredentialAcl -On $script:usersCn -Owner $script:stranger `
                -ContainerDefault 'none'

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -Be $false

            Assert-Detail -Result 'Owner' -Severity 'High'
        }

        It 'fails when an ACE on a container has ObjectType set to the container class GUID' {
            $cnScoped = @{
                Type = 5; Flags = 0; Mask = 0x40000; Sid = $script:stranger
                ObjectType = $script:containerGuid
            }
            Use-KeyCredentialAcl -On $script:usersCn -Ace $cnScoped

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -Be $false

            Assert-Detail -Result 'WriteDacl' -Severity 'High'
        }

        It 'fails when container has <Name> WriteDacl for OU InheritedObjectType' -ForEach @(
            @{ Name = 'non-inherit-only'; Flags = 2 }
            @{ Name = 'inherit-only'; Flags = 0xA }
        ) {
            $ouWriteDacl = @{
                Type = 5; Flags = $Flags; Mask = 0x40000; Sid = $script:stranger
                InheritedObjectType = $script:ouGuid
            }
            Use-KeyCredentialAcl -On $script:usersCn -Ace $ouWriteDacl

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -Be $false

            Assert-Detail -Result 'WriteDacl' -Severity 'High'
        }

        It 'fails when CN=Builtin has WriteDacl scoped to builtinDomain class GUID' {
            $builtinScoped = @{
                Type = 5; Flags = 0; Mask = 0x40000; Sid = $script:stranger
                ObjectType = $script:builtinGuid
            }
            $extra = Get-DirectoryObject -Dn "CN=Builtin,$script:root" `
                -Class @('builtinDomain') -Default 'container' -Ace @($builtinScoped)
            Use-KeyCredentialAcl -ExtraObject @($extra)

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -Be $false

            Assert-Detail -Result 'WriteDacl' -Severity 'High'
        }

        It 'fails when <Name> has an inherit-only KeyCredentialLink ACE' -ForEach @(
            @{ Name = 'CN=Builtin (builtinDomain)'; Dn = 'CN=Builtin'
                Class = @('builtinDomain') }
            @{ Name = 'a container subclass'; Dn = 'CN=Rpc'
                Class = @('container', 'rpcContainer') }
        ) {
            $inheritOnly = @{
                Type = 5; Flags = 0xA; Mask = 0x20; Sid = $script:stranger
                ObjectType = $script:keyGuid; InheritedObjectType = $script:userGuid
            }
            $extra = Get-DirectoryObject -Dn "$Dn,$script:root" -Class $Class `
                -Default 'container' -Ace @($inheritOnly)
            Use-KeyCredentialAcl -ExtraObject @($extra)

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -Be $false

            Assert-Detail -Result 'KeyCredentialLink' -Severity 'High'
        }

        It 'fails in a child domain when an untrusted child-domain trustee holds a right' {
            $allow = @{
                Type = 5; Flags = 2; Mask = 0x20; Sid = $script:stranger
                ObjectType = $script:keyGuid
            }
            Use-ChildState
            Use-KeyCredentialAcl -On $script:helpdesk -Ace $allow

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -Be $false

            Assert-Detail -Result 'KeyCredentialLink' -Severity 'High'
        }

        It 'fails when ordinary user has direct KeyCredentialLink WriteProperty ACE' {
            $alice = Get-FixtureObject -Name 'alice' -Rid '1100'
            $bob = Get-FixtureObject -Name 'bob' -Rid '1102'
            $allow = @{
                Type = 5; Flags = 0; Mask = 0x20; Sid = $script:stranger
                ObjectType = $script:keyGuid
            }
            Use-KeyCredentialAcl -On 'bob' -Ace $allow -Privileged @{ User = @($alice, $bob) }

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -Be $false

            Assert-Detail -Result 'KeyCredentialLink' -Severity 'High'
        }

        It 'fails when ordinary computer has direct KeyCredentialLink WriteProperty ACE' {
            $dc = Get-FixtureController -Name 'DC1' -Rid '1001'
            $wkstn = Get-FixtureObject -Name 'WKSTN1' -Rid '1201'
            $allow = @{
                Type = 5; Flags = 0; Mask = 0x20; Sid = $script:stranger
                ObjectType = $script:keyGuid
            }
            Use-KeyCredentialAcl -On 'WKSTN1' -Ace $allow -Privileged @{
                Computer = @($dc.Computer, $wkstn)
            }

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -Be $false

            Assert-Detail -Result 'KeyCredentialLink' -Severity 'High'
        }

        It 'fails when container subclass has WriteDacl scoped to its own class GUID' {
            $subclassAce = @{
                Type = 5; Flags = 0; Mask = 0x40000; Sid = $script:stranger
                ObjectType = $script:lostAndFoundGuid
            }
            $extra = Get-DirectoryObject -Dn "CN=LostAndFound,$script:root" `
                -Class @('container', 'lostAndFound') -Default 'container' -Ace @($subclassAce)
            Use-KeyCredentialAcl -ExtraObject @($extra)

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -Be $false

            Assert-Detail -Result 'WriteDacl' -Severity 'High'
        }

        It 'fails when KeyCredentialLink deny precedes <Control>' -ForEach @(
            @{ Control = 'WriteDacl'; Mask = 0x40000 }
            @{ Control = 'WriteOwner'; Mask = 0x80000 }
            @{ Control = 'GenericAll'; Mask = 0x10000000 }
        ) {
            $deny = @{
                Type = 6; Flags = 0; Mask = 0x20; Sid = 'S-1-1-0'
                ObjectType = $script:keyGuid
            }
            $allow = @{ Type = 0; Flags = 0; Mask = $Mask; Sid = $script:stranger }
            Use-KeyCredentialAcl -On 'alice' -Ace $deny, $allow

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -Be $false

            Assert-Detail -Result $Control -Severity 'High'
        }

        It 'fails when GenericWrite precedes KeyCredentialLink deny' {
            $allow = @{ Type = 0; Flags = 0; Mask = 0x40000000; Sid = $script:stranger }
            $deny = @{
                Type = 6; Flags = 0; Mask = 0x20; Sid = 'S-1-1-0'
                ObjectType = $script:keyGuid
            }
            Use-KeyCredentialAcl -On 'alice' -Ace $allow, $deny

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -Be $false

            Assert-Detail -Result 'GenericWrite' -Severity 'High'
        }

        It 'fails when no-propagate inherit-only <Name> reaches child accounts' -ForEach @(
            @{ Name = 'KeyCredentialLink (all children)'; Type = 5; Mask = 0x20
                ObjType = '5b47d60f-6090-40b2-9f37-2a4de88f3063'; InheritedType = ''
                Control = 'KeyCredentialLink' }
            @{ Name = 'KeyCredentialLink (user class)'; Type = 5; Mask = 0x20
                ObjType = '5b47d60f-6090-40b2-9f37-2a4de88f3063'
                InheritedType = 'bf967aba-0de6-11d0-a285-00aa003049e2'
                Control = 'KeyCredentialLink' }
            @{ Name = 'GenericAll (all children)'; Type = 0; Mask = 0x10000000
                ObjType = ''; InheritedType = ''; Control = 'GenericAll' }
        ) {
            $noProp = @{
                Type = $Type; Flags = 0xE; Mask = $Mask; Sid = $script:stranger
                ObjectType = $ObjType; InheritedObjectType = $InheritedType
            }
            Use-KeyCredentialAcl -On $script:helpdesk -Ace $noProp

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -Be $false

            Assert-Detail -Result $Control -Severity 'High'
        }
    }

    Context 'fail-closed skips and gaps' {
        It 'skips when List Object mode is enabled and no findings exist' {
            Use-KeyCredentialAcl -State @{
                Configuration = [PSCustomObject]@{ DsHeuristics = '001' }
            }

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'List Object'
        }

        It 'skips when hidden-class objects are found and no findings exist' {
            Use-KeyCredentialAcl -Hidden 2

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped '2 objects that hide their class'
        }

        It '<Label> when hidden-class object is <Where>' -ForEach @(
            @{ Label = 'passes'; Where = 'BCKUPKEY under CN=System'
                Dn = 'CN=BCKUPKEY_P Secret,CN=System,DC=contoso,DC=com'; Want = $true }
            @{ Label = 'skips'; Where = 'an object in an OU'
                Dn = 'CN=hidden,OU=Helpdesk,DC=contoso,DC=com'; Want = $null }
        ) {
            Use-KeyCredentialAcl
            $hiddenDn = $Dn
            Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
                $Filter -like '(&(!(objectClass=user))*'
            } -MockWith ({
                    [PSCustomObject]@{ DistinguishedName = $hiddenDn; Attribute = @{} }
                }.GetNewClosure())

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -Be $Want

            if ($null -eq $Want) { Assert-Detail -Skipped '1 objects that hide their class' }
        }

        It 'skips when an object descriptor is unreadable and no findings exist' {
            Use-KeyCredentialAcl -On $script:helpdesk -NoDescriptor

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'could not be assessed'
        }

        It 'handles incomplete privileged account list: <Name>' -ForEach @(
            @{ Name = 'skips when no findings'; HasFinding = $false; Want = $null }
            @{ Name = 'fails when a certain finding exists'; HasFinding = $true; Want = $false }
        ) {
            $splat = if ($HasFinding) {
                @{ Ace = @(@{ Type = 0; Flags = 0; Mask = 0x40000; Sid = 'S-1-5-11' }) }
            } else { @{} }
            Use-KeyCredentialAcl -On $script:helpdesk @splat -Privileged @{
                Member = @{ 'Domain Admins' = @('ghost') }
            }

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -Be $Want
        }

        It 'skips when DomainControllers is <Name>' -ForEach @(
            @{ Name = 'null'; Controllers = $null; Like = 'DomainControllers not returned' }
            @{ Name = 'empty'; Controllers = @(); Like = 'No DomainControllers returned' }
        ) {
            Use-KeyCredentialAcl -State @{ DomainControllers = $Controllers }

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped $Like
        }

        It 'skips when container LDAP search throws' {
            Use-KeyCredentialAcl
            Mock Search-MtAnssiAdObjectSecurity -ModuleName Maester -MockWith {
                throw 'LDAP unavailable.'
            }

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'LDAP unavailable'
        }

        It 'skips when Get-MtAnssiAdPermissionContext returns a Reason' {
            Use-KeyCredentialAcl
            Mock Get-MtAnssiAdPermissionContext -ModuleName Maester -MockWith {
                [pscustomobject]@{ Reason = 'Privileged accounts could not be listed.' }
            }

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'Privileged accounts could not be listed'
        }

        It 'skips when container search returns no domain root without throwing' {
            Use-KeyCredentialAcl
            Mock Search-MtAnssiAdObjectSecurity -ModuleName Maester -MockWith { @() }

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'domain root'
        }

        It 'skips when Read-MtAnssiAdPermission returns a Reason for privileged targets' {
            Use-KeyCredentialAcl
            Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
                $Filter -eq '(|(objectClass=user)(objectClass=computer))'
            } -MockWith { @() }
            Mock Read-MtAnssiAdPermission -ModuleName Maester -MockWith {
                [pscustomobject]@{ Object = @(); Reason = 'Target read failed.' }
            }

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'Target read failed'
        }

        It 'fails with confirmed container finding even when target ACL read returns Reason' {
            $allow = @{
                Type = 5; Flags = 2; Mask = 0x20; Sid = $script:stranger
                ObjectType = $script:keyGuid
            }
            Use-KeyCredentialAcl -On $script:helpdesk -Ace $allow
            Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
                $Filter -eq '(|(objectClass=user)(objectClass=computer))'
            } -MockWith { @() }
            Mock Read-MtAnssiAdPermission -ModuleName Maester -MockWith {
                [pscustomobject]@{ Object = @(); Reason = 'Target read failed.' }
            }

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -Be $false

            Assert-Detail -Result 'KeyCredentialLink[\s\S]*Target read failed' -Severity 'High'
        }

        It 'fails with confirmed container finding even when hidden-class search throws' {
            $allow = @{
                Type = 5; Flags = 2; Mask = 0x20; Sid = $script:stranger
                ObjectType = $script:keyGuid
            }
            Use-KeyCredentialAcl -On $script:helpdesk -Ace $allow
            Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
                $Filter -like '(&(!(objectClass=user))*'
            } -MockWith { throw 'Hidden search failed.' }

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -Be $false

            Assert-Detail -Result 'KeyCredentialLink[\s\S]*Hidden search failed' -Severity 'High'
        }

        It 'skips when State.<Category> is null and no findings exist' -ForEach @(
            @{ Category = 'Users' }
            @{ Category = 'Computers' }
        ) {
            Use-KeyCredentialAcl -State @{ $Category = $null }

            Test-MtAnssiAdKeyCredentialLinkPermission | Should -BeNullOrEmpty
        }

        It 'returns targets and sets Reason when State.Users is null' {
            Use-KeyCredentialAcl
            $read = InModuleScope Maester {
                $adState = Get-MtADDomainState
                $context = Get-MtAnssiAdPermissionContext -State $adState
                $partial = $adState.PSObject.Copy()
                $partial.Users = $null
                Read-MtAnssiAdKeyCredentialAclObject -State $partial -Context $context
            }

            $read.Target.Count | Should -BeGreaterThan 0
            $read.Reason | Should -Match 'unavailable'
        }
    }
}
