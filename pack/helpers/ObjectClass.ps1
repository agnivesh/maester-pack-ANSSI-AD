function Get-MtAnssiAdCarriedClass {
    <#
    .SYNOPSIS
    Returns the classes of the sensitive objects that inherit entries from an object.

    .DESCRIPTION
    The domain root and the organizational units hold accounts and groups, the domain root holds
    the GPOs and the organizational units below it, an organizational unit holds the nested
    organizational units below it, and the root of the Configuration partition holds the sites.
    The classes derived from user and computer are named too, since an entry is inherited by
    exact class.

    .PARAMETER ObjectClass
    The values of objectClass of the object, the most specific last.

    .EXAMPLE
    Get-MtAnssiAdCarriedClass -ObjectClass 'top', 'organizationalUnit'

    Returns user, computer, the classes derived from them, and group.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [string[]] $ObjectClass
    )

    $principal = @('user', 'computer', 'inetOrgPerson', 'msDS-ManagedServiceAccount',
        'msDS-GroupManagedServiceAccount', 'msDS-DelegatedManagedServiceAccount', 'group')
    $carried = @{
        'domainDNS'          = $principal + @('groupPolicyContainer', 'organizationalUnit')
        'organizationalUnit' = $principal + 'organizationalUnit'
        'configuration'      = @('site')
    }
    $key = [string]@($ObjectClass)[-1]
    if ($carried.ContainsKey($key)) { return $carried[$key] }
}

function Get-MtAnssiAdClassGuid {
    <#
    .SYNOPSIS
    Returns the schemaIDGUID of the class of an object.

    .DESCRIPTION
    The GUIDs come from Microsoft's schema pages (Microsoft Learn, Active Directory schema; for
    delegated managed service accounts MS-ADSC 2.135) and are the same in every forest. The class
    of an object is the last value of objectClass, its most specific structural class (MS-ADTS
    3.1.1.2.4.3). The map holds the classes that the permission checks assess; for another class
    the result is empty, and Get-MtAnssiAdClassProblem decides whether that matters.

    .PARAMETER ObjectClass
    The values of objectClass, in the order the directory returns them.

    .EXAMPLE
    Get-MtAnssiAdClassGuid -ObjectClass 'top', 'person', 'organizationalPerson', 'user'

    Returns bf967aba-0de6-11d0-a285-00aa003049e2.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [string[]] $ObjectClass
    )

    $guid = @{
        'attributeSchema'                     = 'bf967a80-0de6-11d0-a285-00aa003049e2'
        'builtinDomain'                       = 'bf967a81-0de6-11d0-a285-00aa003049e2'
        'certificationAuthority'              = '3fdfee50-47f4-11d1-a9c3-0000f80367c1'
        'classSchema'                         = 'bf967a83-0de6-11d0-a285-00aa003049e2'
        'computer'                            = 'bf967a86-0de6-11d0-a285-00aa003049e2'
        'configuration'                       = 'bf967a87-0de6-11d0-a285-00aa003049e2'
        'contact'                             = '5cb41ed0-0e4c-11d0-a286-00aa003049e2'
        'container'                           = 'bf967a8b-0de6-11d0-a285-00aa003049e2'
        'cRLDistributionPoint'                = '167758ca-47f3-11d1-a9c3-0000f80367c1'
        'dMD'                                 = 'bf967a8f-0de6-11d0-a285-00aa003049e2'
        'dnsNode'                             = 'e0fa1e8c-9b45-11d0-afdd-00c04fd930c9'
        'dnsZone'                             = 'e0fa1e8b-9b45-11d0-afdd-00c04fd930c9'
        'domainDNS'                           = '19195a5b-6da0-11d0-afd3-00c04fd930c9'
        'foreignSecurityPrincipal'            = '89e31c12-8530-11d0-afda-00c04fd930c9'
        'group'                               = 'bf967a9c-0de6-11d0-a285-00aa003049e2'
        'groupPolicyContainer'                = 'f30e3bc2-9ff0-11d1-b603-0000f80367c1'
        'inetOrgPerson'                       = '4828cc14-1437-45bc-9b07-ad6f015e5f28'
        'lostAndFound'                        = '52ab8671-5709-11d1-a9c6-0000f80367c1'
        'msDFSR-Connection'                   = 'e58f972e-64b5-46ef-8d8b-bbc3e1897eab'
        'msDFSR-Content'                      = '64759b35-d3a1-42e4-b5f1-a3de162109b3'
        'msDFSR-ContentSet'                   = '4937f40d-a6dc-4d48-97ca-06e5fbfd3f16'
        'msDFSR-GlobalSettings'               = '7b35dbad-b3ec-486a-aad4-2fec9d6ea6f6'
        'msDFSR-LocalSettings'                = 'fa85c591-197f-477e-83bd-ea5a43df2239'
        'msDFSR-Member'                       = '4229c897-c211-437c-a5ae-dbf705b696e5'
        'msDFSR-ReplicationGroup'             = '1c332fe0-0c2a-4f32-afca-23c5e45a9e77'
        'msDFSR-Subscriber'                   = 'e11505d7-92c4-43e7-bf5c-295832ffc896'
        'msDFSR-Subscription'                 = '67212414-7bcc-4609-87e0-088dad8abdee'
        'msDFSR-Topology'                     = '04828aa9-6e42-4e80-b962-e2fe00754d17'
        'msDS-DelegatedManagedServiceAccount' = '0feb936f-47b3-49f2-9386-1dedc2c23765'
        'msDS-GroupManagedServiceAccount'     = '7b8b558a-93a5-4af7-adca-c017e67f1057'
        'msDS-ManagedServiceAccount'          = 'ce206244-5827-4a86-ba1c-1c0c386c1b64'
        'msKds-ProvRootKey'                   = 'aa02fd41-17e0-4f18-8687-b2239649736b'
        'msExchActiveSyncDevice'              = 'e8b2aff2-59a7-4eac-9a70-819adef701dd'
        'msExchActiveSyncDevices'             = 'c975c901-6cea-4b6f-8319-d67f45449506'
        'msExchDynamicDistributionList'       = '018849b0-a981-11d2-a9ff-00c04f8eedd8'
        'msPKI-Enterprise-Oid'                = '37cfd85c-6719-4ad8-8f9e-8678ba627563'
        'msPKI-PrivateKeyRecoveryAgent'       = '1562a632-44b9-4a7e-a2d3-e426c96a3acc'
        'organizationalUnit'                  = 'bf967aa5-0de6-11d0-a285-00aa003049e2'
        'pKICertificateTemplate'              = 'e5209ca2-3bba-11d2-90cc-00c04fd91ab1'
        'pKIEnrollmentService'                = 'ee4aa692-3bba-11d2-90cc-00c04fd91ab1'
        'publicFolder'                        = 'f0f8ffac-1191-11d0-a060-00aa006c33ed'
        'secret'                              = 'bf967aae-0de6-11d0-a285-00aa003049e2'
        'site'                                = 'bf967ab3-0de6-11d0-a285-00aa003049e2'
        'subSchema'                           = '5a8b3261-c38d-11d1-bbc9-0080c76670c0'
        'user'                                = 'bf967aba-0de6-11d0-a285-00aa003049e2'
    }
    return [string]$guid[[string]@($ObjectClass)[-1]]
}

function Get-MtAnssiAdClassProblem {
    <#
    .SYNOPSIS
    Says why the class of an object keeps its permissions from being judged, if it does.

    .DESCRIPTION
    Some rights matter only on some classes, so an object whose objectClass was not returned
    cannot be judged. Neither can an object of a class whose schemaIDGUID is not known here
    (Get-MtAnssiAdClassGuid) when its DACL allows writing, or changing the permissions or the
    owner, on some object type: that object type may be the class itself, and the entry then
    grants the right on the whole object (MS-ADTS 5.1.3.3.3). An object type that is an attribute
    of Get-MtAnssiAdAceRule, a property set (Get-MtAnssiAdPropertySetGuid) or a common class that
    the pack knows (Get-MtAnssiAdHarmlessChildGuid) is not the unknown class and does not count,
    nor do deny entries and entries for children only. The other entries can still be judged.

    Returns a sentence, or nothing when the object can be judged.

    .PARAMETER ObjectClass
    The values of objectClass; empty when they were not returned.

    .PARAMETER Ace
    The DACL entries of the object, from Get-MtAnssiAdSecurityDescriptorAce.

    .EXAMPLE
    Get-MtAnssiAdClassProblem -ObjectClass $object.ObjectClass -Ace $ace

    Returns nothing for a user.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [string[]] $ObjectClass,

        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Ace
    )

    if (@($ObjectClass).Count -eq 0) {
        return 'The objectClass was not returned: the rights that depend on the class of the ' +
        'object cannot be judged.'
    }
    if (Get-MtAnssiAdClassGuid -ObjectClass $ObjectClass) { return }

    $certain = @('') + @((Get-MtAnssiAdAceRule).ObjectType) + @(Get-MtAnssiAdPropertySetGuid) +
    @(Get-MtAnssiAdHarmlessChildGuid -Account)
    # Write property, WRITE_DAC, WRITE_OWNER, generic write and generic all.
    $whole = 0x20 -bor 0x40000 -bor 0x80000 -bor 0x40000000 -bor 0x10000000
    $write = @($Ace | Where-Object {
            $_.Type -eq 'Allow' -and -not $_.InheritOnly -and $_.ObjectType -notin $certain -and
            ($_.Mask -band $whole) -ne 0
        })
    if ($write.Count -gt 0) {
        return "The class $($ObjectClass[-1]) is not known to the pack: an entry that allows " +
        'writing one part of the object may allow writing all of it.'
    }
}

function Get-MtAnssiAdDisplaySpecifierScript {
    <#
    .SYNOPSIS
    Lists the context menu entries of display specifiers that run a program from a file share.

    .DESCRIPTION
    A static context menu value has the form <order>,<menu text>,<command>. Returns one object
    per adminContextMenu or shellContextMenu value whose command holds a network path anywhere
    (Get-MtAnssiAdUncLocation), with Specifier (the display specifier name and its locale),
    DistinguishedName, Attribute, Command and Location: 'SYSVOL' when every path is on SYSVOL or
    NETLOGON of a trusted server, 'File server' otherwise. Commands that are COM class IDs or
    local paths are left out.

    .PARAMETER DisplaySpecifier
    The display specifiers, as Search-MtAnssiAdLdap returns them: DistinguishedName and an
    Attribute table with name, adminContextMenu and shellContextMenu.

    .PARAMETER TrustedServer
    The servers whose SYSVOL and NETLOGON shares belong to the forest (Get-MtAnssiAdSysvolServer).

    .EXAMPLE
    Get-MtAnssiAdDisplaySpecifierScript -DisplaySpecifier $specifiers -TrustedServer $servers

    Returns the entries that run a program from a file share.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $DisplaySpecifier,

        [AllowEmptyCollection()]
        [string[]] $TrustedServer = @()
    )

    foreach ($specifier in $DisplaySpecifier) {
        $dn = [string]$specifier.DistinguishedName
        $name = [string]@($specifier.Attribute['name'])[0]
        if ($dn -match ',CN=([0-9A-Fa-f]+),CN=DisplaySpecifiers,') { $name += " ($($Matches[1]))" }
        $values = @($specifier.Attribute['adminContextMenu'] |
                ForEach-Object { , @('adminContextMenu', $_) }) +
        @($specifier.Attribute['shellContextMenu'] | ForEach-Object { , @('shellContextMenu', $_) })
        foreach ($pair in $values) {
            $command = (([string]$pair[1]) -split ',', 3)[-1].Trim()
            $location = Get-MtAnssiAdUncLocation -Command $command -TrustedServer $TrustedServer
            if (-not $location) { continue }
            [PSCustomObject]@{
                Specifier         = $name
                DistinguishedName = $dn
                Attribute         = $pair[0]
                Command           = $command
                Location          = $location
            }
        }
    }
}

function Select-MtAnssiAdObjectOfClass {
    <#
    .SYNOPSIS
    Keeps the objects of some classes, and those whose class was not returned.

    .DESCRIPTION
    A value that the identity cannot read behaves in an LDAP filter as if it did not exist
    (MS-ADTS 3.1.1.4.3), so a search by class silently misses an object that hides its
    objectClass, which its owner can do with one deny entry. The filter (objectClass=*) is true
    for every object (MS-ADTS 3.1.1.3.1.3.1): the checks search with it and pick the classes
    here. An object without class is kept, with the Problem that
    ConvertFrom-MtAnssiAdSecurityRow gave it. With Below, it is kept only when it is that
    container or is below it, so that unrelated objects are not counted.

    .PARAMETER Object
    The objects, as Search-MtAnssiAdObjectSecurity returns them.

    .PARAMETER Class
    The classes to keep.

    .PARAMETER Below
    The whole distinguished name of the container where an object without class counts. Without
    it, every object without class counts.

    .EXAMPLE
    Select-MtAnssiAdObjectOfClass -Object $objects -Class 'pKICertificateTemplate'

    Returns the certificate templates and the objects whose class is hidden.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Object,

        [Parameter(Mandatory)]
        [string[]] $Class,

        [string] $Below = ''
    )

    $wanted = [System.Collections.Generic.HashSet[string]]::new($Class,
        [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($item in $Object) {
        $dn = $item.DistinguishedName
        $isKept = if (@($item.ObjectClass).Count -gt 0) {
            $wanted.Overlaps([string[]]$item.ObjectClass)
        } else {
            -not $Below -or $dn -eq $Below -or
            (Test-MtAnssiAdDnBelow -DistinguishedName $dn -ContainerDn $Below)
        }
        if ($isKept) { $item }
    }
}

function Split-MtAnssiAdClassRow {
    <#
    .SYNOPSIS
    Picks the rows of some classes after a search, and those whose class was not returned.

    .DESCRIPTION
    A value that the identity cannot read behaves in an LDAP filter as if it did not exist
    (MS-ADTS 3.1.1.4.3), so a search by class misses an object that hides its objectClass, and
    nothing shows it. The checks therefore search with a filter that does not need the class and
    pick the classes here. Returns Row, the objects of the classes, and Hidden, the objects
    returned without objectClass: they may be of these classes and are not assessed.

    The search bases are never in Hidden: their names say what they are, and Windows lets only
    SYSTEM read some of them by default (crossRefContainer, CN=Partitions).

    .PARAMETER Row
    The rows of Search-MtAnssiAdLdap, read with objectClass.

    .PARAMETER Class
    The classes to keep. When there is none, every row is kept and Hidden is empty.

    .PARAMETER SearchBase
    The distinguished names that were searched.

    .EXAMPLE
    Split-MtAnssiAdClassRow -Row $rows -Class 'displaySpecifier' -SearchBase $base

    Returns the display specifiers in Row and the objects that hide their class in Hidden.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Row,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]] $Class,

        [string[]] $SearchBase = @()
    )

    if ($Class.Count -eq 0) { return [pscustomobject]@{ Row = $Row; Hidden = @() } }
    $wanted = [System.Collections.Generic.HashSet[string]]::new($Class,
        [System.StringComparer]::OrdinalIgnoreCase)
    $kept = [System.Collections.Generic.List[object]]::new()
    $hidden = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $Row) {
        $own = [string[]]@($item.Attribute['objectClass'] | Where-Object { $_ })
        if ($wanted.Overlaps($own)) {
            $kept.Add($item)
        } elseif ($own.Count -eq 0 -and $SearchBase -notcontains $item.DistinguishedName) {
            $hidden.Add($item)
        }
    }
    return [pscustomobject]@{ Row = $kept.ToArray(); Hidden = $hidden.ToArray() }
}

function Test-MtAnssiAdHiddenClassRelevant {
    <#
    .SYNOPSIS
    Tells whether an object that hides its class must be judged as a possible user, group,
    computer, OU or GPO.

    .DESCRIPTION
    Windows itself hides the class of some objects from ordinary accounts (their default
    security descriptor grants them nothing). Counting them as not assessed would skip the test
    in every domain, so they are told by their place or name and left out:

    - everything below CN=System, such as the DPAPI secrets and the password settings, except
      CN=Policies, which holds the GPOs. The schema allows users and groups there, but creating
      or moving one takes a right on CN=System that ordinary accounts do not have by default;
    - the NTDS Quotas, TPM Devices and Infrastructure objects of the domain root and what is
      below them, where the default schema does not allow these classes;
    - the container CN=Keys of the domain root, which Windows Server 2016 and later create for key
      credentials with rights for administrators and key administrators only. An object below it
      counts, since a container can hold a user;
    - the BitLocker recovery information of a computer, told by its name and place
      (Test-MtAnssiAdBitLockerName), when its owner was not read either. Its default security
      descriptor grants access only to Domain Admins and SYSTEM, so an ordinary account that can
      read the owner does not face real BitLocker data. Any other object below a computer counts,
      since a group managed service account may be stored there.

    This is no proof: an object among them may still be one of those that ANSSI judges.
    Select-MtAnssiAdOwnedRow counts what was left out. An object with a SID is never left out.

    Any other object without a class may be one of them: returns $true.

    .PARAMETER DistinguishedName
    The distinguished name of the object.

    .PARAMETER DomainDn
    The distinguished name of the domain root.

    .PARAMETER ComputerDn
    The distinguished names of the computers read.

    .PARAMETER HasSid
    The search returned an objectSid for the object.

    .PARAMETER HasOwner
    The search returned the security descriptor, with the owner, of the object.

    .EXAMPLE
    Test-MtAnssiAdHiddenClassRelevant -DistinguishedName $dn -DomainDn 'DC=x' -ComputerDn $set

    Returns $false for CN=BCKUPKEY_P Secret,CN=System,DC=x.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [string] $DistinguishedName,

        [Parameter(Mandatory)]
        [string] $DomainDn,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.HashSet[string]] $ComputerDn,

        [switch] $HasSid,

        [switch] $HasOwner
    )

    if ($HasSid) { return $true }
    if ($DistinguishedName -eq "CN=Keys,$DomainDn") { return $false }
    $policies = "CN=Policies,CN=System,$DomainDn"
    if (Test-MtAnssiAdDnBelow -DistinguishedName $DistinguishedName -ContainerDn $policies) {
        return $true
    }
    foreach ($name in 'System', 'NTDS Quotas', 'TPM Devices', 'Infrastructure') {
        $container = "CN=$name,$DomainDn"
        if ($DistinguishedName -eq $container -or (Test-MtAnssiAdDnBelow -ContainerDn $container `
                    -DistinguishedName $DistinguishedName)) { return $false }
    }

    if ($HasOwner) { return $true }
    return -not (Test-MtAnssiAdBitLockerName -DistinguishedName $DistinguishedName `
            -ComputerDn $ComputerDn)
}

function Test-MtAnssiAdRuleClass {
    <#
    .SYNOPSIS
    Tells whether an entry gives the right of a rule on the object or on objects below it.

    .DESCRIPTION
    A rule without classes fits every object. Otherwise the right matters on an object of one of
    the classes, or on one that passes the entry on to such objects (Get-MtAnssiAdCarriedClass).
    The entry must then reach them: be inherited by more than the direct children (Inherits), and
    by every class or by one of those of the rule. The classes derived from user and computer
    count as these.

    .PARAMETER Ace
    The entry, as returned by Get-MtAnssiAdSecurityDescriptorAce.

    .PARAMETER Rule
    One row of Get-MtAnssiAdAceRule.

    .PARAMETER ObjectClass
    Every class of the object that carries the entry.

    .EXAMPLE
    Test-MtAnssiAdRuleClass -Ace $ace -Rule $rule -ObjectClass 'top', 'domainDNS'

    Returns $true for an entry on group members that the groups of the domain inherit.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [object] $Ace,

        [Parameter(Mandatory)]
        [object] $Rule,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]] $ObjectClass
    )

    if (Test-MtAnssiAdAceAppliesHere -Ace $Ace -Rule $Rule -ObjectClass $ObjectClass) {
        return $true
    }
    if (-not $Ace.Inherits) { return $false }

    $guid = @(Get-MtAnssiAdRuleTargetGuid -Rule $Rule -ObjectClass $ObjectClass)
    if ($guid.Count -eq 0) { return $false }
    return $Ace.InheritedObjectType -in (@('') + $guid)
}
