function Add-MtAnssiAdUnseenDnsAdmins {
    <#
    .SYNOPSIS
    Adds DnsAdmins to the context of a check that did not have it.

    .DESCRIPTION
    Adds the group of Find-MtAnssiAdUnseenDnsAdmins to Principal and to the index and the members
    in Privileged, with the members that only their memberOf attribute shows
    (Expand-MtAnssiAdGroupMember) and the accounts whose primary group it, or a group nested in
    it that the run had not walked, is (Get-MtAnssiAdUnseenPrimaryGroup), so that it is judged
    like a group that Maester returned. The tables that the other checks of the run share are
    not changed. Returns the group in the form
    of Maester's groups. Throws, and changes nothing, when a search fails.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .PARAMETER Row
    The row of the search, with member and objectSid.

    .EXAMPLE
    $group = Add-MtAnssiAdUnseenDnsAdmins -Context $context -Row $row

    Returns the group.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
        'PSUseSingularNouns', '', Justification = 'DnsAdmins is the name of one group.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $Context,

        [Parameter(Mandatory)]
        [object] $Row
    )

    $dn = [string]$row.DistinguishedName
    $sid = ConvertFrom-MtAnssiAdSidValue -Value @($row.Attribute['objectSid'])[0]
    $group = [pscustomobject]@{
        DistinguishedName = $dn; Name = 'DnsAdmins'; SamAccountName = 'DnsAdmins'
        Sid = [pscustomobject]@{ Value = [string]$sid }; IsCriticalSystemObject = $null
    }

    $privileged = $Context.Privileged
    $map = $privileged.MemberMap.Clone()
    $map[$dn] = @($row.Attribute['member'] | Where-Object { $_ })
    $found = Expand-MtAnssiAdGroupMember -Evidence $Context.Evidence -MemberMap $map -GroupDn $dn
    $entry = New-MtAnssiAdDirectoryEntry -Kind Group -Item $group -PrimaryGroup @{}
    $new = @($entry) + @($found.Keys | Where-Object {
            $_ -ne $dn -and -not $privileged.HiddenCount.ContainsKey($_) } |
            ForEach-Object { $privileged.Index.ByDn[$_] } | Where-Object { $_ })
    $primaryGroup = Get-MtAnssiAdUnseenPrimaryGroup -Context $Context -Entry $new

    $hidden = $privileged.HiddenCount.Clone()
    $noMember = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@($privileged.NoMember), [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($name in $found.Keys) {
        # A group that was walked before has its hidden members in the list by now.
        if (-not $hidden.ContainsKey($name)) { $hidden[$name] = $found[$name] }
        # The run took a group as empty before memberOf was searched for it.
        if (@($map[$name]).Count -gt 0) { $null = $noMember.Remove($name) }
    }
    # An account can also be in the group through its primary group alone.
    $isPrimary = $primaryGroup.Values -contains ([string]$sid -split '-')[-1]
    $null = if ($isPrimary) { $noMember.Remove($dn) }
    elseif (@($map[$dn]).Count -eq 0) { $noMember.Add($dn) }
    $privileged.MemberMap, $privileged.HiddenCount, $privileged.NoMember = $map, $hidden, $noMember
    $privileged.PrimaryGroup = $primaryGroup
    Add-MtAnssiAdDirectoryEntry -Index $privileged.Index -Entry $entry -DomainSid $Context.DomainSid
    $Context.Principal = @($Context.Principal) + $group
    return $group
}

function Find-MtAnssiAdUnseenDnsAdmins {
    <#
    .SYNOPSIS
    Looks for DnsAdmins by its account name alone when Maester returned no such group.

    .DESCRIPTION
    Maester finds the groups by their class, so a group that hides its class is missing, and
    whoever owns it can arrange that. The account name is unique in a domain. An object with that
    name is taken for the group unless its class, or its account type (sAMAccountType), shows
    something else.

    Returns Group, with DistinguishedName and Sid, added to the context
    (Add-MtAnssiAdUnseenDnsAdmins), or $null; and Gap, a sentence for the result that names the
    group found or says that a search failed, empty when there is no such group.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .EXAMPLE
    $unseen = Find-MtAnssiAdUnseenDnsAdmins -Context $context

    Returns the group in $unseen.Group.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
        'PSUseSingularNouns', '', Justification = 'DnsAdmins is the name of one group.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $Context
    )

    $result = [pscustomobject]@{ Group = $null; Gap = '' }

    # Global, universal and domain local groups, for security and for distribution.
    $groupType = '268435456', '268435457', '536870912', '536870913'
    try {
        $row = Search-MtAnssiAdLdap -Evidence $Context.Evidence `
            -SearchBase $Context.NamingContext.Domain -Filter '(sAMAccountName=DnsAdmins)' `
            -Attribute 'objectClass', 'sAMAccountType', 'member' -BinaryAttribute 'objectSid' |
            Where-Object {
                $class = @($_.Attribute['objectClass'] | Where-Object { $_ })
                $type = [string]@($_.Attribute['sAMAccountType'])[0]
                'group' -in $class -or
                ($class.Count -eq 0 -and (-not $type -or $type -in $groupType))
            } | Select-Object -First 1
        if ($null -eq $row) { return $result }
        $result.Group = Add-MtAnssiAdUnseenDnsAdmins -Context $Context -Row $row
        $result.Gap = 'Maester did not return DnsAdmins, and the pack found it only by its ' +
        "account name ($(Get-MtSafeMarkdown $row.DistinguishedName)): the group may hide its " +
        'class or members.'
    } catch {
        $message = ConvertTo-MtAnssiAdOneLine -Text $_.Exception.Message -MaxLength 200
        $result.Gap = 'Maester returned no group named DnsAdmins, and the search of the pack ' +
        "for it failed: $(Get-MtSafeMarkdown $message)"
    }
    return $result
}

function Get-MtAnssiAdDnsAdminsMember {
    <#
    .SYNOPSIS
    Lists the members of DnsAdmins that are not privileged accounts.

    .DESCRIPTION
    The DNS service creates the group and it has no fixed RID, so it is found by its account
    name, which is not translated. Its members are followed through nested groups and primary
    groups, with the members that only their memberOf attribute shows
    (Read-MtAnssiAdGroupMemberMap).

    When Maester returned no such group, the pack looks for one that hides its class
    (Find-MtAnssiAdUnseenDnsAdmins); Gap then names it, or says that the search failed.

    Returns Sid and DistinguishedName of the group (empty when it was not found),
    Member, Gap and Note. Member has one row per member that is not in the trusted set, with
    Member (its distinguished name), Sid, Uncertain and Why (Get-MtAnssiAdCollectedGroupMember,
    Get-MtAnssiAdUncollectedGroupMember). In a child domain, the trusted set is completed with
    the administrators of the forest root (Add-MtAnssiAdRootTrustee). A nested group that
    stands for ordinary accounts, such as Domain Users, has one row, and its members have none.
    Gap is a sentence for the result when members may be missing. Note names the groups without
    members that were taken as empty.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .EXAMPLE
    $dnsAdmins = Get-MtAnssiAdDnsAdminsMember -Context $context

    Returns the members in $dnsAdmins.Member.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $Context
    )

    $result = [pscustomobject]@{
        Sid = ''; DistinguishedName = ''; Member = @(); Gap = ''; Note = '' }
    $index = $Context.Privileged.Index
    $group = @($Context.Principal | Where-Object {
            $_.SamAccountName -eq 'DnsAdmins' -and
            $index.ByDn[[string]$_.DistinguishedName].Kind -eq 'Group' })[0]
    if ($null -eq $group) {
        $unseen = Find-MtAnssiAdUnseenDnsAdmins -Context $Context
        $group, $result.Gap = $unseen.Group, $unseen.Gap
        if ($null -eq $group) { return $result }
    }

    $result.DistinguishedName = [string]$group.DistinguishedName
    # The pack may have read a SID that Maester could not.
    $result.Sid = [string]$index.ByDn[$result.DistinguishedName].Sid
    $reach = Get-MtAnssiAdGroupReach -GroupDn $result.DistinguishedName -Index $index `
        -MemberMap (Get-MtAnssiAdNarrowMemberMap -Privileged $Context.Privileged)
    Add-MtAnssiAdRootTrustee -Context $Context `
        -Sid @($reach.Account | ForEach-Object { $_.Entry.Sid } | Where-Object { $_ })
    $known = foreach ($entry in $reach.Account.Entry) {
        Get-MtAnssiAdCollectedGroupMember -Context $Context -Entry $entry
    }
    $broad = foreach ($dn in $reach.Group) {
        $sid = [string]$index.ByDn[$dn].Sid
        if (Test-MtAnssiAdBroadSid -Sid $sid) {
            [pscustomobject]@{ Member = [string]$dn; Sid = $sid; Uncertain = $false }
        }
    }
    $walk = [pscustomobject]@{
        Index = $index; PrimaryGroup = $Context.Privileged.PrimaryGroup
        Group = @($reach.Group | Where-Object { $_ -notin $broad.Member })
        DomainSid = $Context.DomainSid
    }
    $outside = @($reach.Unresolved | Where-Object { $_ -notin $broad.Member }) +
    @(Get-MtAnssiAdUncollectedMember -Result $walk | ForEach-Object { $_.DistinguishedName })
    $other = Get-MtAnssiAdUncollectedGroupMember -DistinguishedName $outside `
        -TrustedSid $Context.TrustedSid
    $result.Member = @(@($broad) + @($known) + @($other) | Where-Object { $_ } |
            Sort-Object -Property Member -Unique)
    $gap = Format-MtAnssiAdDnsAdminsGap -Privileged $Context.Privileged -Group $reach.Group
    $result.Gap = "$($result.Gap) $gap".Trim()
    if ($Context.Privileged.NoMember.Contains($result.DistinguishedName)) {
        $result.Note = 'DnsAdmins returned no member and was taken as empty, as it is by ' +
        'default: a restriction on reading its members would go unnoticed.'
    }
    $nested = Format-MtAnssiAdEmptyNestedNote -Privileged $Context.Privileged `
        -Group $reach.Group -Root $result.DistinguishedName
    $result.Note = "$($result.Note) $nested".Trim()
    return $result
}

function Get-MtAnssiAdDnsZoneSetting {
    <#
    .SYNOPSIS
    Reads the zone type and the dynamic update setting stored in the dNSProperty values of a zone.

    .DESCRIPTION
    Each dNSProperty value holds a DataLength, NameLength, Flag, Version and Id (four bytes each,
    little-endian), the data and a one-byte name (Microsoft Learn, MS-DNSP 2.3.2.1). Returns Type
    and AllowUpdate, each read from the first data byte of its property:

    - Type, DSPROPERTY_ZONE_TYPE (Id 1): 1 primary, 2 secondary, 3 stub, 4 forwarder
      (MS-DNSP 2.2.5.1.1). A property without data means the documented default, a primary zone.
    - AllowUpdate, DSPROPERTY_ZONE_ALLOW_UPDATE (Id 2): 0 none, 1 nonsecure and secure
      (ZONE_UPDATE_UNSECURE), 2 secure only. Per MS-DNSP 2.3.2.1, DataLength == 0 denotes the
      documented default, 0 (ZONE_UPDATE_OFF).

    A setting whose property is missing is $null. Values shorter than the header and the name
    byte (21 bytes) are ignored.

    .PARAMETER Property
    The raw dNSProperty values of the zone.

    .EXAMPLE
    Get-MtAnssiAdDnsZoneSetting -Property $zone.Attribute['dNSProperty']

    Returns Type 1 and AllowUpdate 1 for a primary zone that accepts nonsecure updates.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Property
    )

    $setting = [pscustomobject]@{ Type = $null; AllowUpdate = $null }
    foreach ($value in $Property) {
        $bytes = [byte[]]$value
        if ($bytes.Length -lt 21) { continue }
        $id = [BitConverter]::ToUInt32($bytes, 16)
        $data = $null
        if ([BitConverter]::ToUInt32($bytes, 0) -gt 0) { $data = [int]$bytes[20] }
        if ($id -eq 1) { $setting.Type = $data ?? 1 }
        if ($id -eq 2) { $setting.AllowUpdate = $data ?? 0 }
    }
    return $setting
}

function Get-MtAnssiAdDnsZoneFinding {
    <#
    .SYNOPSIS
    Reads the dynamic update setting of each DNS zone, with the ANSSI level of the zone.

    .DESCRIPTION
    Returns one row per object with Name (the distinguished name when no name can be read, so
    that the object is reported and not lost), DistinguishedName, Kind (from
    Get-MtAnssiAdDnsZoneKind: Zone, Conflict, RootHint or Internal; only a Zone is a zone that
    the DNS server serves and the caller judges), Type and AllowUpdate (from
    Get-MtAnssiAdDnsZoneSetting: Type 1 is a primary zone; AllowUpdate 0 none, 1 nonsecure and
    secure, 2 secure only; $null when not read), Partition (the custom partition that holds the
    zone, $null for the standard places) and Level. ANSSI checks the zone of the domain
    and the _msdcs zones at level 1 and every other zone at level 3. Rows are sorted by level,
    then name.

    .PARAMETER Zone
    The dnsZone objects, as Read-MtAnssiAdDnsZone returns them in Row: DistinguishedName, an
    Attribute table with name and dNSProperty (bytes), and Partition.

    .PARAMETER DnsRoot
    The DNS name of the domain.

    .EXAMPLE
    Get-MtAnssiAdDnsZoneFinding -Zone $zones -DnsRoot 'contoso.com'

    Returns rows with Name, DistinguishedName, Kind, Type, AllowUpdate, Partition and Level.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Zone,

        [Parameter(Mandatory)]
        [string] $DnsRoot
    )

    $rows = foreach ($item in $Zone) {
        $name = [string]@($item.Attribute['name'])[0]
        if (-not $name -and $item.DistinguishedName -match '^DC=([^,]+),') { $name = $Matches[1] }
        if (-not $name) { $name = [string]$item.DistinguishedName }
        $level = 3
        if ($name -eq $DnsRoot -or $name -like '_msdcs.*') { $level = 1 }
        $setting = Get-MtAnssiAdDnsZoneSetting -Property $item.Attribute['dNSProperty']
        [PSCustomObject]@{
            Name              = $name
            DistinguishedName = $item.DistinguishedName
            Kind              = Get-MtAnssiAdDnsZoneKind -Name $name
            Type              = $setting.Type
            AllowUpdate       = $setting.AllowUpdate
            Partition         = $item.Partition
            Level             = $level
        }
    }
    return @($rows | Sort-Object -Property Level, Name)
}

function Get-MtAnssiAdDnsZoneGap {
    <#
    .SYNOPSIS
    Says which DNS zones the check of dynamic updates could not assess, or nothing.

    .DESCRIPTION
    Returns a markdown-safe text, empty when every zone could be assessed, that names:

    - the standard DNS partitions that the domain controller does not hold
      (Get-MtAnssiAdDnsZoneScope), whose zones the pack cannot read there;
    - the objects of CN=Partitions returned without their nCName or their class: the partition
      that each may stand for is unknown;
    - the zones whose type was not read, among them the objects that hide their class, and the
      primary zones whose dynamic update setting is not 0, 1 or 2, for example because it was not
      read; their number and their names, up to 10, then "and N more". Zones of other types are
      not judged, so their update setting does not matter;
    - that no zone was found at all: the identity may lack read access, or DNS may not be stored
      in Active Directory.

    .PARAMETER Zone
    The rows of Get-MtAnssiAdDnsZoneFinding whose Kind is Zone.

    .PARAMETER Unhosted
    The standard DNS partitions that the domain controller does not hold.

    .PARAMETER UnreadCrossRef
    The distinguished names of the crossRef objects that could not be read, and of the objects of
    CN=Partitions that hide their class.

    .EXAMPLE
    Get-MtAnssiAdDnsZoneGap -Zone $zones -Unhosted $scope.Unhosted

    Returns '' when every zone could be assessed.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Zone,

        [AllowEmptyCollection()]
        [string[]] $Unhosted = @(),

        [AllowEmptyCollection()]
        [string[]] $UnreadCrossRef = @()
    )

    $gap = ''
    if ($Unhosted.Count -gt 0) {
        $gap += 'The domain controller read does not hold these DNS partitions, whose zones ' +
        "were not assessed: $(Get-MtSafeMarkdown ($Unhosted -join ', ')). "
    }
    if ($UnreadCrossRef.Count -gt 0) {
        $gap += 'These objects of CN=Partitions were returned without their nCName or their ' +
        'class, so a partition that holds DNS zones may have been missed: ' +
        "$(Get-MtSafeMarkdown ($UnreadCrossRef -join ', ')). "
    }
    $unread = @($Zone | Where-Object {
            $null -eq $_.Type -or ($_.Type -eq 1 -and $_.AllowUpdate -notin 0, 1, 2)
        })
    if ($unread.Count -gt 0) {
        $list = ($unread | Select-Object -First 10 | ForEach-Object { $_.Name }) -join ', '
        if ($unread.Count -gt 10) { $list += ", and $($unread.Count - 10) more" }
        $gap += 'DNS zones whose class, type or dynamic update setting could not be read were ' +
        "not assessed ($($unread.Count)): $(Get-MtSafeMarkdown $list). "
    }
    if ($Zone.Count -eq 0) {
        $gap += 'No DNS zone stored in Active Directory was found: the identity may lack read ' +
        'access, or DNS may not be stored in Active Directory. '
    }
    return $gap
}

function Get-MtAnssiAdDnsZoneScope {
    <#
    .SYNOPSIS
    Finds where the DNS zones stored in Active Directory are, on the domain controller read.

    .DESCRIPTION
    Zones are stored below CN=System of the domain naming context (older zones), in the
    DomainDnsZones partition of the domain, in the ForestDnsZones partition of the forest, and in
    any custom application partition created for DNS. A domain controller holds a DNS partition
    only when it is a DNS server for it, and lists the partitions it holds in the namingContexts
    of its RootDSE. The custom partitions are the other application partitions of the forest
    (Get-MtAnssiAdApplicationPartition, from the crossRefs of CN=Partitions), except the
    DomainDnsZones partitions of other domains, whose zones belong to those domains. The
    directory does not mark which custom partitions hold DNS zones. A partition whose type was
    not returned is handled like a custom one.

    Returns:

    - SearchBase: CN=System of the domain and the standard DNS partitions the controller holds;
    - CustomBase: the custom partitions it holds;
    - Unhosted: the standard DNS partitions (DomainDnsZones, ForestDnsZones) it does not hold,
      whose zones were not assessed;
    - UnreadCrossRef: the crossRefs returned without their nCName, and the objects of
      CN=Partitions that hide their class: each may stand for a partition;
    - Note: the custom partitions it does not hold (Format-MtAnssiAdUncheckedPartition). They may
      hold no DNS zone, so they do not prevent a verdict;
    - DnsRoot: the DNS name of the domain;
    - Reason: a sentence to skip the test with when the domain or the RootDSE was not returned,
      the DNS name of the domain was not read, or the crossRefs could not be read
      (Read-MtAnssiAdObject); it is $null otherwise.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .EXAMPLE
    $scope = Get-MtAnssiAdDnsZoneScope -State $adState

    Returns the search bases of the DNS zones.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $State
    )

    $scope = [pscustomobject]@{
        SearchBase = @(); CustomBase = @(); Unhosted = @(); UnreadCrossRef = @(); Note = ''
        DnsRoot = $null; Reason = $null
    }
    $scope.Reason = Get-MtAnssiAdMissingDataReason -State $State -Name 'Domain', 'RootDSE'
    if ($scope.Reason) { return $scope }

    $scope.DnsRoot = [string]$State.Domain.DnsRoot
    if (-not $scope.DnsRoot) {
        $scope.Reason = 'The DNS name of the domain was not read: the zone that ANSSI rates ' +
        'level 1 is found by it.'
        return $scope
    }

    $rootDse = $State.RootDSE
    $read = Read-MtAnssiAdObject -State $State -Subject 'partitions of the forest' `
        -SearchBase "CN=Partitions,$($rootDse.ConfigurationNamingContext)" `
        -Class 'crossRef' -Attribute 'nCName', 'systemFlags', 'Enabled', 'objectClass' `
        -RequireRow
    if ($read.Reason) {
        $scope.Reason = $read.Reason
        return $scope
    }

    $application = Get-MtAnssiAdApplicationPartition -CrossRef $read.Row -Exclude @(
        [string]$rootDse.ConfigurationNamingContext, [string]$rootDse.SchemaNamingContext,
        [string]$rootDse.DefaultNamingContext, [string]$rootDse.RootDomainNamingContext)
    $standard = @("DC=DomainDnsZones,$($rootDse.DefaultNamingContext)",
        "DC=ForestDnsZones,$($rootDse.RootDomainNamingContext)")
    $custom = @($application.Name + $application.Untyped | Where-Object {
            $_ -notlike 'DC=DomainDnsZones,*' -and $standard -notcontains $_
        })
    $hosted = @($rootDse.NamingContexts | Where-Object { $standard -contains $_ })
    $scope.SearchBase = @("CN=System,$($rootDse.DefaultNamingContext)") + $hosted
    $scope.Unhosted = @($standard | Where-Object { $hosted -notcontains $_ })
    $scope.CustomBase = @($rootDse.NamingContexts | Where-Object { $custom -contains $_ })
    $scope.UnreadCrossRef = @($application.Unread) +
    @($read.Hidden | ForEach-Object { $_.DistinguishedName })
    $unchecked = @($custom | Where-Object { $scope.CustomBase -notcontains $_ })
    $scope.Note = Format-MtAnssiAdUncheckedPartition `
        -Custom @($unchecked | Where-Object { $application.Untyped -notcontains $_ }) `
        -Untyped @($unchecked | Where-Object { $application.Untyped -contains $_ })
    return $scope
}

function Search-MtAnssiAdDnsZone {
    <#
    .SYNOPSIS
    Reads the DNS zones below a container or partition, and the objects that may be one.

    .DESCRIPTION
    Windows DNS keeps its zones directly below CN=MicrosoftDNS of a partition or of CN=System. The
    first search finds the dnsZone objects anywhere below the base, and that container. A search
    by class misses a zone that hides its class (MS-ADTS 3.1.1.4.3), so a second search, one level
    deep, reads the class of every object directly below the container. One level is enough: the
    records, of which there can be very many, are below the zones. Containers of that name in
    other places are not searched: a user who may create containers could add any number.

    Returns Row, the zones with name, objectClass and dNSProperty, then the objects that hide
    their class, with an empty Attribute table, and Failure, the error of the second search, $null
    when there was none. Throws when the first search fails.

    A zone that hides its class in another place, or in a container that hides its name, is missed.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .PARAMETER SearchBase
    The distinguished name of the container or partition to search under.

    .EXAMPLE
    Search-MtAnssiAdDnsZone -Evidence $evidence -SearchBase 'DC=DomainDnsZones,DC=contoso,DC=com'

    Returns the zones of the partition.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $Evidence,

        [Parameter(Mandatory)]
        [string] $SearchBase
    )

    $rows = @(Search-MtAnssiAdLdap -Evidence $Evidence -SearchBase $SearchBase `
            -Filter '(|(objectClass=dnsZone)(name=MicrosoftDNS))' `
            -Attribute 'name', 'objectClass' -BinaryAttribute 'dNSProperty')
    $result = [pscustomobject]@{
        Row     = @($rows | Where-Object { $_.Attribute['objectClass'] -contains 'dnsZone' })
        Failure = $null
    }
    $container = "CN=MicrosoftDNS,$SearchBase"
    if ($rows.DistinguishedName -notcontains $container) { return $result }
    try {
        $child = @(Search-MtAnssiAdLdap -Evidence $Evidence -SearchBase $container `
                -Scope OneLevel -Filter '(objectClass=*)' -Attribute 'objectClass')
        $result.Row += @((Split-MtAnssiAdClassRow -Row $child -Class 'dnsZone').Hidden)
    } catch {
        $result.Failure = $_
    }
    return $result
}

function Read-MtAnssiAdDnsZone {
    <#
    .SYNOPSIS
    Reads the DNS zones stored in Active Directory, or says why they were not read.

    .DESCRIPTION
    Reads each place with Search-MtAnssiAdDnsZone. When one of the standard places fails (the
    System container and the standard DNS partitions), nothing can be judged. A failure in a
    custom partition, or of the search for zones that hide their class, does not discard the zones
    found.

    Returns Row (the dnsZone objects, with name and dNSProperty, the objects that hide their class
    and may be zones, without any attribute, and Partition, the name of the custom partition that
    holds the zone, for those read from one), Failure (a markdown-safe text that names each
    place that could not be read, with the error; empty when there is none), Note (how many
    zones of known class were read, and as whom) and Reason (a sentence to skip the test with when
    the standard places were not read, $null otherwise).

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .PARAMETER Scope
    The scope returned by Get-MtAnssiAdDnsZoneScope.

    .EXAMPLE
    $read = Read-MtAnssiAdDnsZone -State $adState -Scope $scope

    Returns the zones in $read.Row, or the reason to skip in $read.Reason.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $State,

        [Parameter(Mandatory)]
        [object] $Scope
    )

    $result = [pscustomobject]@{ Row = @(); Failure = ''; Note = $null; Reason = $null }
    $context = Get-MtAnssiAdReadContext -State $State
    $zone = [System.Collections.Generic.List[object]]::new()
    foreach ($base in @($Scope.SearchBase) + @($Scope.CustomBase)) {
        $isCustom = $Scope.CustomBase -contains $base
        $subject = "The objects of CN=MicrosoftDNS,$(Get-MtSafeMarkdown $base)"
        try {
            $found = Search-MtAnssiAdDnsZone -SearchBase $base -Evidence $State.ProtocolEvidence
            $row = @($found.Row)
            $failure = $found.Failure
            if ($isCustom) { $row | Add-Member -NotePropertyName Partition $base -Force }
            $zone.AddRange([object[]]$row)
        } catch {
            if (-not $isCustom) {
                $result.Reason = (Format-MtAnssiAdReadFailure -Subject 'The DNS zones' `
                        -ErrorRecord $_ -SafeIdentity $context.SafeIdentity) +
                $context.CredentialNote
                return $result
            }
            $subject = "The DNS zones of the partition $(Get-MtSafeMarkdown $base)"
            $failure = $_
        }
        if ($failure) {
            $text = Format-MtAnssiAdReadFailure -ErrorRecord $failure -Subject $subject `
                -SafeIdentity $context.SafeIdentity
            $result.Failure += $text.TrimEnd('.') + '. '
        }
    }
    $result.Row = $zone.ToArray()
    $known = @($zone | Where-Object { $_.Attribute.ContainsKey('objectClass') }).Count
    $result.Note = Format-MtAnssiAdReadNote -Subject "The DNS zones ($known)" -Context $context
    return $result
}

function Test-MtAnssiAdDnsAdminsSid {
    <#
    .SYNOPSIS
    Tells whether a SID is, or may be, that of DnsAdmins.

    .DESCRIPTION
    DnsAdmins has no fixed RID. When its SID is known, only that SID counts. Otherwise any SID of
    the domain that no collected object has may be the one; a SID of another domain, a
    well-known one or that of a collected object cannot.

    .PARAMETER Sid
    The SID to test.

    .PARAMETER DnsAdmins
    The result of Get-MtAnssiAdDnsAdminsMember.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .EXAMPLE
    Test-MtAnssiAdDnsAdminsSid -Sid $row.Sid -DnsAdmins $dnsAdmins -Context $context

    Returns $true for the default entry of DnsAdmins on the MicrosoftDNS container.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Sid,
        [Parameter(Mandatory)] [object] $DnsAdmins,
        [Parameter(Mandatory)] [object] $Context
    )

    if ($DnsAdmins.Sid) { return $Sid -eq $DnsAdmins.Sid }
    return $Sid -like "$($Context.DomainSid)-*" -and
    -not $Context.Privileged.Index.BySid.ContainsKey($Sid)
}

function Select-MtAnssiAdDnsAdminsRight {
    <#
    .SYNOPSIS
    Keeps the rights of DnsAdmins only when an account that is not privileged has them.

    .DESCRIPTION
    The DNS service gives DnsAdmins control of the MicrosoftDNS container, and ANSSI says that its
    members have the permission by default. The right is therefore reported when the group has a
    member that is not privileged, and it is certain when that member is. It is uncertain when
    every such member may be privileged after all, or when members may be hidden. Without such a
    member nobody uses the right, and the rows of the group are left out. While the SID of
    DnsAdmins is not known, a right of any SID of the domain that was not collected may be that of
    DnsAdmins: it is always uncertain, whoever the members are. Rows of other principals are
    returned as they are.

    .PARAMETER Row
    The rows of Get-MtAnssiAdUntrustedRight.

    .PARAMETER DnsAdmins
    The result of Get-MtAnssiAdDnsAdminsMember.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .EXAMPLE
    Select-MtAnssiAdDnsAdminsRight -Row $rows -DnsAdmins $dnsAdmins -Context $context

    Returns the rows to report.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Row,

        [Parameter(Mandatory)]
        [object] $DnsAdmins,

        [Parameter(Mandatory)]
        [object] $Context
    )

    # While the SID is not known, a row may as well be that of an account the pack cannot judge.
    $isCertain = $DnsAdmins.Sid -and
    @($DnsAdmins.Member | Where-Object { -not $_.Uncertain }).Count -gt 0
    $isPossible = -not $DnsAdmins.Sid -or $DnsAdmins.Member.Count -gt 0 -or $DnsAdmins.Gap
    $why = 'The members of DnsAdmins may be privileged, or some of them may be hidden.'
    if (-not $DnsAdmins.Sid) {
        $why = 'It was not collected, and may be DnsAdmins, whose SID is not known: the ' +
        'group has rights here by default.'
    }
    foreach ($item in $Row) {
        if (-not (Test-MtAnssiAdDnsAdminsSid -Sid $item.Sid -DnsAdmins $DnsAdmins `
                    -Context $Context)) { $item; continue }
        if (-not $isPossible) { continue }
        $item | Add-Member -NotePropertyName Uncertain -NotePropertyValue (-not $isCertain) -Force
        $item | Add-Member -NotePropertyName Certain -NotePropertyValue $isCertain -Force
        $item | Add-Member -NotePropertyName Why -NotePropertyValue $why -Force
        $item
    }
}
