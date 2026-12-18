function Confirm-MtAnssiAdEmptyGroup {
    <#
    .SYNOPSIS
    Tells whether a group that shows no member can be accepted as empty.

    .DESCRIPTION
    Active Directory returns an attribute the identity cannot read as if it did not exist
    (MS-ADTS 3.1.1.4.3), so an identity that cannot read group membership sees every group empty.
    To tell the two apart, the members of the built-in Users group (S-1-5-32-545) are read in the
    same way, as the same identity. It has members by default, is in CN=Builtin and is not
    protected by AdminSDHolder (Microsoft, "Active Directory security groups"), so the ordinary
    permissions apply to it. When its member attribute lists its members, the identity can read
    group membership. When the memberOf search finds a member that it does not list, its member
    attribute is hidden, at least in part, so nothing is proven.

    A read restriction on the empty group alone is not noticed: the note says so.

    Returns Note and Reason, both markdown-safe. Note is the text for the result when the group is
    accepted as empty, $null otherwise. Reason is the text to skip the test with when Users shows
    no member, does not list every member, is not found or cannot be read, $null otherwise. It
    names the identity.

    Call it only for a group whose member attribute and memberOf search both returned nothing.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .PARAMETER Name
    The empty group as the reason names it, for example
    'the Pre-Windows 2000 Compatible Access group (S-1-5-32-554)'.

    .EXAMPLE
    $check = Confirm-MtAnssiAdEmptyGroup -State $adState -Name $name

    Returns the note in $check.Note, or the reason to skip in $check.Reason.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $State,

        [Parameter(Mandatory)]
        [string] $Name
    )

    $result = [pscustomobject]@{ Note = $null; Reason = $null }
    $users = 'the built-in Users group (S-1-5-32-545)'
    $context = Get-MtAnssiAdReadContext -State $State
    $problem = 'that group was not found.'
    try {
        $group = Get-MtAnssiAdGroupMember -Evidence $State.ProtocolEvidence -Sid 'S-1-5-32-545'
        $count = @($group.Member | Where-Object { $_ }).Count
        $hidden = [int]$group.HiddenCount
        if ($group) { $problem = 'that group shows none either.' }
        if ($hidden -gt 0) {
            $problem = 'the member attribute of that group is hidden from it, at least in part. ' +
            "Members found only by their memberOf attribute: $hidden."
        }
    } catch {
        $count = 0
        $problem = Format-MtAnssiAdReadFailure -Subject 'the members of that group' `
            -ErrorRecord $_ -SafeIdentity $context.SafeIdentity
    }

    if ($count -gt 0 -and $hidden -eq 0) {
        $result.Note = "The group shows no member. It was accepted as empty because $users lists " +
        "its members to the same identity: $count. A read restriction on this group alone " +
        'would not be noticed. '
        return $result
    }
    $result.Reason = "The pack, reading as $($context.SafeIdentity), found no member of $Name. " +
    "An empty group is accepted only when $users lists its members to the same identity, and " +
    "$problem The identity may lack read access to group membership." + $context.CredentialNote
    return $result
}

function Expand-MtAnssiAdGroupMember {
    <#
    .SYNOPSIS
    Adds to a member map the members that only memberOf shows, for groups and those nested in them.

    .DESCRIPTION
    Starts from the given groups and goes down one nesting level at a time. For each level it
    runs Search-MtAnssiAdMemberOf once for all its groups, and replaces the members of each group
    in the map with the union of Merge-MtAnssiAdGroupMember. The groups among these members are
    the next level; a group is read once, so a loop in the nesting ends. A group that the map
    does not hold is left out.

    Changes the map. Returns a hashtable, whose keys ignore case, from the distinguished name of
    each group read to its HiddenCount, the number of members that it did not list.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .PARAMETER GroupDn
    The distinguished names of the groups to start from.

    .PARAMETER MemberMap
    A hashtable from the distinguished name of each group of the domain to its members.

    .EXAMPLE
    $hidden = Expand-MtAnssiAdGroupMember -Evidence $evidence -GroupDn $roots -MemberMap $member

    Returns the number of hidden members of each group read.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $Evidence,

        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [string[]] $GroupDn,

        [Parameter(Mandatory)]
        [hashtable] $MemberMap
    )

    $hidden = @{}
    $level = @($GroupDn | Where-Object { $MemberMap.ContainsKey($_) })
    while ($level.Count -gt 0) {
        $found = Search-MtAnssiAdMemberOf -Evidence $Evidence -GroupDn $level
        $next = @{}
        foreach ($dn in $level) {
            $union = Merge-MtAnssiAdGroupMember -Listed $MemberMap[$dn] -Found $found[$dn]
            $MemberMap[$dn] = $union.Member
            $hidden[$dn] = $union.HiddenCount
            foreach ($child in $union.Member) {
                if ($MemberMap.ContainsKey($child)) { $next[$child] = $true }
            }
        }
        $level = @($next.Keys | Where-Object { -not $hidden.ContainsKey($_) })
    }
    Write-Verbose "Read the members of $($hidden.Count) nested groups by memberOf."
    return $hidden
}

function Expand-MtAnssiAdNestedGroupChild {
    <#
    .SYNOPSIS
    Collects members from a nested security group and reports whether the read is incomplete.

    .DESCRIPTION
    Skips distribution groups (groupType without 0x80000000): they cannot be used as a security
    principal, so their members gain no access through them. A group whose groupType could not
    be read is not expanded and counts as incomplete, since it may be a security group. Enriches
    each member with ContainingGroup, appends it to AllMembers and enqueues it for further
    expansion. Returns $true when the read is incomplete: the group has HiddenCount above 0, any
    domain member without a SID, no readable groupType, or no member at all (an identity that
    cannot read the member attribute or the memberOf of the members sees the group as empty).

    .PARAMETER Group
    The group object returned by Get-MtAnssiAdGroupMember.

    .PARAMETER AllMembers
    The list accumulating all discovered members.

    .PARAMETER Queue
    The breadth-first traversal queue.

    .EXAMPLE
    Expand-MtAnssiAdNestedGroupChild -Group $nested -AllMembers $all -Queue $queue

    Returns $true if the group's membership is incomplete, $false otherwise.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [object] $Group,

        [Parameter(Mandatory)]
        [System.Collections.Generic.List[object]] $AllMembers,

        [Parameter(Mandatory)]
        [System.Collections.Generic.Queue[object]] $Queue
    )

    if ($null -eq $Group.GroupType) { return $true }
    if (([int64]$Group.GroupType -band 0x80000000L) -eq 0) {
        return $false
    }

    $incomplete = $Group.HiddenCount -gt 0 -or @($Group.Member).Count -eq 0
    foreach ($child in $Group.Member) {
        if ($null -eq $child.Sid -and $child.IsInDomain -ne $false) {
            $incomplete = $true
        }
        $enriched = $child | Add-Member -NotePropertyName ContainingGroup `
            -NotePropertyValue $Group.DistinguishedName -Force -PassThru
        $AllMembers.Add($enriched)
        $Queue.Enqueue($enriched)
    }
    return $incomplete
}

function Get-MtAnssiAdBlindMember {
    <#
    .SYNOPSIS
    Returns the uncollected members of the domain that may be groups with members of their own.

    .DESCRIPTION
    A privileged group can hold a member that Maester did not return. The pack reads every group
    it can see, so a member that the pack sees as a user or with another class holds nobody. One
    that it cannot see, or whose class it cannot read, may be a hidden group: its members are
    not known.

    .PARAMETER DistinguishedName
    The members in the domain that were not collected.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount, whose PrimaryGroup has a key for each user
    that the pack read.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .EXAMPLE
    Get-MtAnssiAdBlindMember -DistinguishedName $inside -Privileged $p -Evidence $evidence

    Returns the distinguished names that may be groups.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [string[]] $DistinguishedName,

        [Parameter(Mandatory)]
        [object] $Privileged,

        [Parameter(Mandatory)] [AllowNull()]
        [object] $Evidence
    )

    $unknown = @($DistinguishedName | Where-Object {
            -not $Privileged.PrimaryGroup.ContainsKey($_) })
    if ($unknown.Count -eq 0) { return }
    $leaf = foreach ($row in Search-MtAnssiAdLdapByDn -Evidence $Evidence `
            -DistinguishedName $unknown -Attribute 'objectClass') {
        $class = @($row.Attribute['objectClass'] | Where-Object { $_ })
        if ($class.Count -gt 0 -and 'group' -notin $class) { $row.DistinguishedName }
    }
    $unknown | Where-Object { $_ -notin $leaf }
}

function Get-MtAnssiAdCollectedGroupMember {
    <#
    .SYNOPSIS
    Returns the row of a collected account that is a member of a group, unless it is trusted.

    .DESCRIPTION
    The row has Member (the distinguished name), Sid, Uncertain and Why. Why is the reason of
    Get-MtAnssiAdTrusteeDoubt when the account may be privileged. An account whose SID was not
    read is uncertain, and has its distinguished name as Sid.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .PARAMETER Entry
    The entry of the account in the index of Get-MtAnssiAdDirectoryIndex.

    .EXAMPLE
    Get-MtAnssiAdCollectedGroupMember -Context $context -Entry $entry

    Returns one row, or nothing for a privileged account.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $Context,

        [Parameter(Mandatory)]
        [object] $Entry
    )

    if ($Context.TrustedSid.Contains($Entry.Sid)) { return }
    $dn = [string]$Entry.Item.DistinguishedName
    if (-not $Entry.Sid) {
        return [pscustomobject]@{
            Member = $dn; Sid = $dn; Uncertain = $true; Why = 'Its SID was not read.' }
    }
    $why = Get-MtAnssiAdTrusteeDoubt -Context $Context -Sid $Entry.Sid
    return [pscustomobject]@{
        Member = $dn; Sid = $Entry.Sid; Uncertain = [bool]$why; Why = $why }
}

function Get-MtAnssiAdDeniedGroupFact {
    <#
    .SYNOPSIS
    Finds the default members that the Denied RODC Password Replication Group lacks for certain.

    .DESCRIPTION
    Compares the SIDs of the direct members with the default members
    (Get-MtAnssiAdDeniedGroupGap). In a child domain, the SIDs of members of other domains are
    read first (Read-MtAnssiAdOutsideMemberSid).

    Each member whose SID was not read could be a default member that seems missing: one held in
    the domain, a default member of the domain; one of another domain, Schema Admins or
    Enterprise Admins of the forest root. Returns Missing, the default members not found;
    CertainCount, how many of them are missing whatever the unread members are; and Note, what
    was not read of the members of other domains.

    .PARAMETER Read
    The result of Read-MtAnssiAdGroupMember for the group.

    .PARAMETER Scope
    The result of Get-MtAnssiAdDeniedGroupScope.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .EXAMPLE
    Get-MtAnssiAdDeniedGroupFact -Read $read -Scope $scope -Evidence $adState.ProtocolEvidence

    Returns Missing, CertainCount and Note.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Read,
        [Parameter(Mandatory)] [object] $Scope,
        [Parameter(Mandatory)] [AllowNull()] [object] $Evidence
    )

    $outside = [pscustomobject]@{ Sid = @(); UnreadCount = 0; Note = '' }
    if ($Scope.ForestRootSid -and $Scope.ForestRootSid -ne $Scope.DomainSid) {
        $outside = Read-MtAnssiAdOutsideMemberSid -Group $Read.Group -Evidence $Evidence
    }
    $missing = @(Get-MtAnssiAdDeniedGroupGap -DomainSid $Scope.DomainSid `
            -MemberSid (@($Read.Group.Member.Sid) + $outside.Sid) `
            -ForestRootSid $Scope.ForestRootSid)
    $own = @($missing | Where-Object { $_.Sid -like "$($Scope.DomainSid)-*" }).Count
    return [pscustomobject]@{
        Missing      = $missing
        CertainCount = [Math]::Max(0, $own - $Read.Unread.Count) +
        [Math]::Max(0, $missing.Count - $own - $outside.UnreadCount)
        Note         = $outside.Note
    }
}

function Get-MtAnssiAdDeniedGroupGap {
    <#
    .SYNOPSIS
    Finds the default members missing from the Denied RODC Password Replication Group.

    .DESCRIPTION
    ANSSI requires the Denied RODC Password Replication Group (domain RID 572) to hold Domain
    Controllers (516), Read-only Domain Controllers (521), Group Policy Creator Owners (520),
    Domain Admins (512), Cert Publishers (517), the krbtgt account (502), Schema Admins (518) and
    Enterprise Admins (519). Schema Admins and Enterprise Admins exist only in the forest root
    domain, so their SID starts with the SID of that domain. They are left out when it is not
    known.

    Returns one object with Name, Rid and Sid for each expected member whose SID is not among
    the given member SIDs, in the order above.

    .PARAMETER MemberSid
    The SIDs of the direct members of the group.

    .PARAMETER DomainSid
    The SID of the domain.

    .PARAMETER ForestRootSid
    The SID of the forest root domain, or empty when it is not known.

    .EXAMPLE
    Get-MtAnssiAdDeniedGroupGap -MemberSid $sids -DomainSid $sid -ForestRootSid $rootSid

    Returns the missing default members.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()]
        [string[]] $MemberSid,

        [Parameter(Mandatory)]
        [string] $DomainSid,

        [Parameter(Mandatory)] [AllowEmptyString()]
        [string] $ForestRootSid
    )

    $expected = [System.Collections.Generic.List[object]]::new()
    $expected.Add(@{ Rid = 516; Name = 'Domain Controllers' })
    $expected.Add(@{ Rid = 521; Name = 'Read-only Domain Controllers' })
    $expected.Add(@{ Rid = 520; Name = 'Group Policy Creator Owners' })
    $expected.Add(@{ Rid = 512; Name = 'Domain Admins' })
    $expected.Add(@{ Rid = 517; Name = 'Cert Publishers' })
    $expected.Add(@{ Rid = 502; Name = 'krbtgt' })
    if ($ForestRootSid) {
        $expected.Add(@{ Rid = 518; Name = 'Schema Admins'; Domain = $ForestRootSid })
        $expected.Add(@{ Rid = 519; Name = 'Enterprise Admins'; Domain = $ForestRootSid })
    }

    $missing = foreach ($item in $expected) {
        $domain = if ($item.Domain) { $item.Domain } else { $DomainSid }
        $sid = "$domain-$($item.Rid)"
        if ($MemberSid -notcontains $sid) {
            [pscustomobject]@{ Name = $item.Name; Rid = $item.Rid; Sid = $sid }
        }
    }

    return @($missing)
}

function Get-MtAnssiAdDeniedGroupScope {
    <#
    .SYNOPSIS
    Reads what the check of the Denied RODC Password Replication Group needs from Maester's data.

    .DESCRIPTION
    The group is found by the domain SID followed by 572 (Get-MtAnssiAdDomainSid). Schema Admins
    and Enterprise Admins exist only in the forest root domain, which is the domain scanned when
    the RootDSE names the same root and default naming contexts. In another domain, the SID of the
    root is looked up (Get-MtAnssiAdForestRoot).

    Returns DomainSid, ForestRootSid, Gap and Reason. Gap is a markdown-safe sentence that says
    why Schema Admins and Enterprise Admins were not checked when ForestRootSid is empty: the
    test then does not pass. Reason is a sentence to skip the test with when the domain or the
    RootDSE was not returned, the domain SID was not read, or the RootDSE does not name both
    naming contexts; it is $null otherwise.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Domain and Trusts categories.

    .EXAMPLE
    $scope = Get-MtAnssiAdDeniedGroupScope -State $adState

    Returns the SIDs of the domain and of the forest root domain.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $State
    )

    $scope = [pscustomobject]@{
        DomainSid = $null; ForestRootSid = ''; Gap = ''; Reason = $null
    }
    $scope.Reason = Get-MtAnssiAdMissingDataReason -State $State -Name 'Domain', 'RootDSE'
    if ($scope.Reason) { return $scope }

    $scope.DomainSid = Get-MtAnssiAdDomainSid -Domain $State.Domain
    $default = [string]$State.RootDSE.DefaultNamingContext
    $root = [string]$State.RootDSE.RootDomainNamingContext
    if (-not $scope.DomainSid) {
        $scope.Reason = 'The SID of the domain was not read: the group is found by it.'
    } elseif (-not $default -or -not $root) {
        $scope.Reason = 'The RootDSE does not name the forest root domain: Schema Admins and ' +
        'Enterprise Admins are expected only there.'
    }
    if ($scope.Reason) { return $scope }

    if ($default -eq $root) {
        $scope.ForestRootSid = $scope.DomainSid
        return $scope
    }
    $forestRoot = Get-MtAnssiAdForestRoot -State $State
    $scope.ForestRootSid = $forestRoot.Sid
    if (-not $forestRoot.Sid) {
        $scope.Gap = 'Schema Admins (518) and Enterprise Admins (519) belong to the forest root ' +
        "domain and were not checked. $(Get-MtSafeMarkdown $forestRoot.Reason) "
    }
    return $scope
}

function Get-MtAnssiAdGroupEdge {
    <#
    .SYNOPSIS
    Builds the nesting edges between groups from both member and memberOf.

    .DESCRIPTION
    A nesting shows in two places: in the member attribute of the parent group, and in memberOf
    of the member group, a back link that the directory derives from member. Each is checked for
    read access against the security descriptor of its own object. An edge from parent to member
    is kept when either side shows it. Both attributes belong to the Group-Membership property
    set, so an identity denied that set sees neither and the edge is lost; memberOf helps only
    when a restriction hides one attribute, or one group of the two. Only groups of the lookup
    are kept: a row whose distinguished name is not in the lookup is skipped. Each edge appears
    once.

    Returns Forward (a hashtable from each group to the groups it holds) and Reverse (from each
    group to the groups that hold it), both keyed by every group of the lookup, with sets of
    distinguished names compared without regard to case.

    .PARAMETER Group
    The groups, as rows of Search-MtAnssiAdLdap with the attributes member and memberOf.

    .PARAMETER Lookup
    A hashtable whose keys are the distinguished names of the groups.

    .EXAMPLE
    $edge = Get-MtAnssiAdGroupEdge -Group $rows -Lookup $byDn

    Returns the Forward and Reverse edges of the nesting graph.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Group,

        [Parameter(Mandatory)]
        [hashtable] $Lookup
    )

    $comparer = [System.StringComparer]::OrdinalIgnoreCase
    $forward = @{}
    $reverse = @{}
    foreach ($dn in $Lookup.Keys) {
        $forward[$dn] = [System.Collections.Generic.HashSet[string]]::new($comparer)
        $reverse[$dn] = [System.Collections.Generic.HashSet[string]]::new($comparer)
    }

    foreach ($item in $Group) {
        $node = [string]$item.DistinguishedName
        if (-not $Lookup.ContainsKey($node)) { continue }
        $children = Select-MtAnssiAdGroupMember -Member $item.Attribute['member'] -Group $Lookup
        foreach ($child in $children) {
            if ($forward[$node].Add($child)) { $null = $reverse[$child].Add($node) }
        }
        $parents = Select-MtAnssiAdGroupMember -Member $item.Attribute['memberOf'] -Group $Lookup
        foreach ($parent in $parents) {
            if ($forward[$parent].Add($node)) { $null = $reverse[$node].Add($parent) }
        }
    }

    return [pscustomobject]@{ Forward = $forward; Reverse = $reverse }
}

function Get-MtAnssiAdGroupLoop {
    <#
    .SYNOPSIS
    Finds the loops in group nesting among the groups the pack read.

    .DESCRIPTION
    Builds the nesting graph from the member and memberOf attributes of each group
    (Get-MtAnssiAdGroupEdge), keeping the groups of the input (distinguished names compared
    without regard to case), and returns its cycles: sets of groups that are, through nesting,
    members of each other, and groups that are members of themselves. Each loop is returned
    once, as its groups sorted by name; the loops are sorted by the name of their first group. A
    group is named by its name attribute, or by its distinguished name when the name was not
    read.

    .PARAMETER Group
    The groups, as rows of Search-MtAnssiAdLdap with the attributes name, member and memberOf.

    .EXAMPLE
    Get-MtAnssiAdGroupLoop -Group $rows

    Returns one object per loop, with Group (the groups in it, each with Name and
    DistinguishedName) and the DistinguishedName of its first group.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Group
    )

    # A hashtable compares its string keys without regard to case, as the directory does.
    $byDn = @{}
    foreach ($item in $Group) {
        $name = [string]@($item.Attribute['name'])[0]
        if (-not $name) { $name = [string]$item.DistinguishedName }
        $byDn[[string]$item.DistinguishedName] = [pscustomobject]@{
            Name              = $name
            DistinguishedName = [string]$item.DistinguishedName
        }
    }

    $edge = Get-MtAnssiAdGroupEdge -Group $Group -Lookup $byDn
    $order = @(Get-MtAnssiAdDepthFirstOrder -Node @($edge.Forward.Keys) -Edge $edge.Forward)
    $cycles = @(Get-MtAnssiAdStrongComponent -Order $order -Forward $edge.Forward `
            -Reverse $edge.Reverse)
    $loops = foreach ($cycle in $cycles) {
        $members = @($cycle | ForEach-Object { $byDn[$_] } | Sort-Object -Property Name)
        [pscustomobject]@{ Group = $members; DistinguishedName = $members[0].DistinguishedName }
    }
    return @($loops | Sort-Object -Property { $_.Group[0].Name })
}

function Get-MtAnssiAdGroupMember {
    <#
    .SYNOPSIS
    Reads the direct members of a group of the domain found by its SID, with the SID of each.

    .DESCRIPTION
    The names of the groups that Windows creates are translated in localized installations, so
    the group is found by its objectSid. Two searches run with Search-MtAnssiAdLdap under the
    domain naming context of Maester's connection, as the identity running Maester:

    1. (&(objectClass=group)(objectSid=<SID>)): the group and its member values (read in ranges
       to the end).
    2. (memberOf=<group DN>): the objectSid of each member held in the domain, including the
       foreign security principals that stand for Everyone, Anonymous Logon or Authenticated
       Users. It always runs.

    Active Directory returns an attribute the identity cannot read as if it did not exist
    (MS-ADTS 3.1.1.4.3), so a group whose member attribute is hidden looks empty. The members
    are therefore the member values of the group and, in addition, every object the second
    search returns (memberOf is read on each member, not on the group). This finds members held
    in the domain when only the member attribute of the group is hidden; a deny on the Membership
    property set, which holds both attributes, hides both, and the group then looks empty.

    Returns $null when no group has the SID. Otherwise returns DistinguishedName, HiddenCount (the
    number of members that only the second search found: above 0, the group does not list every
    member to the identity, and others may be missing) and Member: one object per member with
    DistinguishedName, Sid and IsInDomain. Sid is $null when the second search did not return the
    member: a member of another domain of the forest, or an object the identity cannot read.
    IsInDomain tells whether the member's DN is in the domain naming context (its DC= components,
    read by Get-MtAnssiAdDnDomain, name the same domain). Throws when a search fails, so a caller
    never works on part of the members.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .PARAMETER Sid
    The SID of the group, for example S-1-5-32-554.

    .EXAMPLE
    Get-MtAnssiAdGroupMember -Evidence $adState.ProtocolEvidence -Sid 'S-1-5-32-554'

    Returns the Pre-Windows 2000 Compatible Access group and its members.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $Evidence,

        [Parameter(Mandatory)]
        [string] $Sid
    )

    $groupFilter = "(&(objectClass=group)(objectSid=$(ConvertTo-MtAnssiAdSidFilter -Sid $Sid)))"
    $group = @(Search-MtAnssiAdLdap -Evidence $Evidence -Filter $groupFilter `
            -Attribute @('member', 'groupType') -BinaryAttribute 'objectSid') |
        Select-Object -First 1
    if ($null -eq $group) {
        Write-Verbose "No group has the SID $Sid."
        return $null
    }

    $dnFilter = ConvertTo-MtAnssiAdLdapFilterValue -Value $group.DistinguishedName
    $rows = Search-MtAnssiAdLdap -Evidence $Evidence -Filter "(memberOf=$dnFilter)" `
        -Attribute @('objectClass', 'groupType') -BinaryAttribute 'objectSid'
    $sidByDn = @{}
    $objectClassByDn = @{}
    $groupTypeByDn = @{}
    foreach ($row in $rows) {
        $bytes = @($row.Attribute['objectSid'])[0]
        $sidByDn[$row.DistinguishedName] = ConvertFrom-MtAnssiAdSidByte -Byte $bytes
        $objectClassByDn[$row.DistinguishedName] = $row.Attribute['objectClass']
        $groupTypeByDn[$row.DistinguishedName] = @($row.Attribute['groupType'])[0]
    }
    $union = Merge-MtAnssiAdGroupMember -Listed $group.Attribute['member'] `
        -Found @($rows | ForEach-Object { $_.DistinguishedName })
    Write-Verbose "Group ${Sid}: memberOf found $($union.HiddenCount) members it does not list."

    $domain = Get-MtAnssiAdDnDomain -DistinguishedName ([string]$Evidence.DefaultNamingContext)
    $member = foreach ($dn in $union.Member) {
        [pscustomobject]@{
            DistinguishedName = [string]$dn
            Sid               = $sidByDn[[string]$dn]
            IsInDomain        = $domain -eq (Get-MtAnssiAdDnDomain -DistinguishedName $dn)
            ObjectClass       = $objectClassByDn[[string]$dn]
            GroupType         = $groupTypeByDn[[string]$dn]
        }
    }
    $withSid = @($member | Where-Object { $null -ne $_.Sid }).Count
    Write-Verbose "Group $Sid has $($union.Member.Count) members, $withSid read with a SID."
    return [pscustomobject]@{
        DistinguishedName = $group.DistinguishedName
        GroupType         = @($group.Attribute['groupType'])[0]
        HiddenCount       = $union.HiddenCount
        Member            = @($member)
    }
}

function Get-MtAnssiAdGroupReach {
    <#
    .SYNOPSIS
    Finds every account a group reaches through its members, nested groups and primary groups.

    .DESCRIPTION
    Walks the group and the groups nested in it, without regard to case and once each, so a
    loop in the nesting ends. For each group it adds the accounts that are its members (Link
    Member) and the accounts whose primary group it is (Link PrimaryGroup).

    A member that is not in the index (an object of another domain or forest, such as a foreign
    security principal, or an object the collector did not return) and a group whose members
    were not read are returned as Unresolved: the accounts behind them are not known.

    .PARAMETER GroupDn
    The distinguished name of the group to start from.

    .PARAMETER MemberMap
    A hashtable from the distinguished name of each group to its members.

    .PARAMETER Index
    The index of Get-MtAnssiAdDirectoryIndex.

    .EXAMPLE
    Get-MtAnssiAdGroupReach -GroupDn $dn -MemberMap $map.Member -Index $index

    Returns Account (each with Entry and Link), Unresolved (distinguished names) and Group (the
    distinguished names of the groups walked).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [string] $GroupDn,

        [Parameter(Mandatory)]
        [hashtable] $MemberMap,

        [Parameter(Mandatory)]
        [hashtable] $Index
    )

    $visited = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    $pending = [System.Collections.Generic.Stack[string]]::new()
    $pending.Push($GroupDn)
    $account = [System.Collections.Generic.List[object]]::new()
    $unresolved = [System.Collections.Generic.List[string]]::new()

    while ($pending.Count -gt 0) {
        $current = $pending.Pop()
        if (-not $visited.Add($current)) { continue }
        if (-not $MemberMap.ContainsKey($current)) {
            $unresolved.Add($current)
            continue
        }
        foreach ($memberDn in $MemberMap[$current]) {
            $entry = $Index.ByDn[[string]$memberDn]
            if ($null -eq $entry) {
                $unresolved.Add([string]$memberDn)
            } elseif ($entry.Kind -eq 'Group') {
                $pending.Push([string]$memberDn)
            } else {
                $account.Add([pscustomobject]@{ Entry = $entry; Link = 'Member' })
            }
        }
        foreach ($entry in $Index.ByPrimaryGroup[[string]$Index.ByDn[$current].Sid]) {
            $account.Add([pscustomobject]@{ Entry = $entry; Link = 'PrimaryGroup' })
        }
    }

    return [pscustomobject]@{
        Account    = $account.ToArray()
        Unresolved = $unresolved.ToArray()
        Group      = [string[]]@($visited)
    }
}

function Get-MtAnssiAdGroupTokenState {
    <#
    .SYNOPSIS
    Tells whether a group enters the access token of its members.

    .DESCRIPTION
    Only security groups do. Returns 'Yes' for a security group, 'No' for a distribution group and
    'Unknown' when the type of the group was not read: Maester then gives Distribution with the
    scope Unknown, while every group that was read has a scope.

    .PARAMETER Group
    The group, as collected for the Groups category, or $null.

    .EXAMPLE
    Get-MtAnssiAdGroupTokenState -Group $index.ByDn[$dn].Item

    Returns 'Yes', 'No' or 'Unknown'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [object] $Group
    )

    if ($Group.GroupScope -notin 'DomainLocal', 'Global', 'Universal') { return 'Unknown' }
    if ($Group.GroupCategory -eq 'Security') { return 'Yes' }
    return 'No'
}

function Get-MtAnssiAdGroupWithoutMember {
    <#
    .SYNOPSIS
    Returns the groups that show no member to the identity.

    .DESCRIPTION
    A group is kept when the search returned it without a member attribute and the member map
    holds no member for it, after Expand-MtAnssiAdGroupMember added those found by memberOf.
    Returns their distinguished names.

    .PARAMETER Row
    The rows returned by Search-MtAnssiAdLdap for (objectClass=group) with member.

    .PARAMETER MemberMap
    A hashtable from the distinguished name of each group to its members.

    .EXAMPLE
    Get-MtAnssiAdGroupWithoutMember -Row $groups -MemberMap $member

    Returns the distinguished names of the groups without members.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Row,

        [Parameter(Mandatory)]
        [hashtable] $MemberMap
    )

    $names = [System.Collections.Generic.List[string]]::new()
    foreach ($item in $Row) {
        $dn = [string]$item.DistinguishedName
        if (-not $item.Attribute.ContainsKey('member') -and $MemberMap[$dn].Count -eq 0) {
            $names.Add($dn)
        }
    }
    return $names.ToArray()
}

function Get-MtAnssiAdHiddenGroupDn {
    <#
    .SYNOPSIS
    Names the objects that may be groups of the domain, but whose nesting was not judged.

    .DESCRIPTION
    Returns the distinguished names, each once, of:

    - the objects that hide their class;
    - the groups that the memberOf attribute of a group read names, when they belong to the same
      domain and the search did not return them. An object that holds members is a group, so it
      hides its class and its members, or the search could not see it at all.

    Objects of other naming contexts, which memberOf can name too, are left out: the search reads
    the domain alone. Their names can end with that of the domain: a child domain and the DNS
    partitions add a DC component in front of it, and the configuration partition, which holds the
    schema, is below the forest root domain. A container of another domain that is only named
    Configuration belongs to that domain, so the partition is compared by its full name.

    .PARAMETER Row
    Every row of the search, as Search-MtAnssiAdLdap returns them with memberOf.

    .PARAMETER Group
    The rows that are groups.

    .PARAMETER Hidden
    The rows that hide their class.

    .PARAMETER DomainDn
    The distinguished name of the domain root.

    .PARAMETER ConfigurationDn
    The distinguished name of the configuration partition. When it is empty, its objects count as
    objects of the domain.

    .EXAMPLE
    Get-MtAnssiAdHiddenGroupDn -Row $rows -Group $groups -Hidden $hidden -DomainDn 'DC=x' `
        -ConfigurationDn 'CN=Configuration,DC=x'

    Returns nothing when every group of the domain was read.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [object[]] $Row,

        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [object[]] $Group,

        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [object[]] $Hidden,

        [Parameter(Mandatory)]
        [string] $DomainDn,

        [Parameter(Mandatory)] [AllowEmptyString()]
        [string] $ConfigurationDn
    )

    $ignoreCase = [System.StringComparer]::OrdinalIgnoreCase
    $seen = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)
    foreach ($item in $Row) { $null = $seen.Add([string]$item.DistinguishedName) }
    foreach ($item in $Hidden) { [string]$item.DistinguishedName }

    $other = @("DC=[^,]+,$([regex]::Escape($DomainDn))"; [regex]::Escape($ConfigurationDn)) -ne ''
    $other = $other -join '|'
    $otherContext = "(?i)(?:^|(?<=[^\\](?:\\\\)*),)(?:$other)$"
    foreach ($item in $Group) {
        foreach ($holder in $item.Attribute['memberOf']) {
            if ($seen.Add($holder) -and $holder -notmatch $otherContext -and
                (Test-MtAnssiAdDnBelow -DistinguishedName $holder -ContainerDn $DomainDn)) {
                $holder
            }
        }
    }
}

function Get-MtAnssiAdKnownRootGroup {
    <#
    .SYNOPSIS
    Finds the Enterprise Admins group of the forest root among the members not followed.

    .DESCRIPTION
    In a child domain, Administrators holds Enterprise Admins of the forest root by default. Its
    members cannot be read there, but who they are is known: the group is accepted, and every pass
    and every failure names the limit (Format-MtAnssiAdForestRootNote). It is recognised only by
    its SID, the SID of the forest root followed by 519, never by its name, which can be changed
    or imitated. The SIDs come from a second read of the member attribute of the groups that hold
    a member of another domain (Read-MtAnssiAdMemberReference). Any other member of another domain
    stays unresolved, and so does this one when its SID, or that of the root, is not known.

    Returns DistinguishedName, the names of the group (none in the forest root domain), and Gap,
    why a SID could not be read, for the list of Get-MtAnssiAdPrivilegedListGap.

    .PARAMETER Result
    The result object of Get-MtAnssiAdPrivilegedAccount, with Group and MemberMap.

    .PARAMETER Unresolved
    The distinguished names of the members that could not be followed.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .EXAMPLE
    Get-MtAnssiAdKnownRootGroup -Result $result -Unresolved $names -State $adState

    Returns CN=Enterprise Admins,CN=Users,DC=contoso,DC=com in the domain child.contoso.com.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Result,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [string[]] $Unresolved,
        [Parameter(Mandatory)] [object] $State
    )

    $known = [pscustomobject]@{ DistinguishedName = [string[]]@(); Gap = [string[]]@() }
    $isChild = Test-MtAnssiAdChildDomain -Domain $State.Domain
    if (-not $isChild -or $Unresolved.Count -eq 0) { return $known }
    $domainDn = [string]$State.ProtocolEvidence.DefaultNamingContext
    if (-not $domainDn) {
        $known.Gap = @('the name of the domain is not known, so members of other domains cannot ' +
            'be told from its own')
        return $known
    }
    $outside = @($Unresolved | Where-Object {
            -not (Test-MtAnssiAdDnInDomain -DistinguishedName $_ -DomainDn $domainDn) })
    if ($outside.Count -eq 0) { return $known }

    $root = Get-MtAnssiAdForestRoot -State $State
    if (-not $root.Sid) {
        $known.Gap = @('the SID of the forest root is not known ' +
            "($(Get-MtSafeMarkdown $root.Reason))")
        return $known
    }
    try {
        $member = Read-MtAnssiAdMemberReference -Result $Result -Member $outside `
            -Evidence $State.ProtocolEvidence
    } catch {
        $message = ConvertTo-MtAnssiAdOneLine -Text $_.Exception.Message -MaxLength 300
        $known.Gap = @("the SIDs of members in other domains could not be read " +
            "($(Get-MtSafeMarkdown $message))")
        return $known
    }
    $known.DistinguishedName = [string[]]@($member | Where-Object {
            $_.Sid -eq "$($root.Sid)-519" -and $_.DistinguishedName -in $outside } |
            ForEach-Object { $_.DistinguishedName } | Sort-Object -Unique)
    return $known
}

function Get-MtAnssiAdMembershipDoubt {
    <#
    .SYNOPSIS
    Says why a collected principal may be in a privileged group that does not show it.

    .DESCRIPTION
    Matters only when a privileged group hides members, or holds a member whose SID was not read
    or that may be a hidden group (Get-MtAnssiAdBlindMember). Without such a gap nothing about the
    principal's other groups can make it privileged.

    The membership of the principal, read from its own side, then decides
    (Get-MtAnssiAdOwnMembership). It is in doubt when it, or a group above it, names the hidden
    group; when it is not known which groups it is in; and, if members or a whole group are
    hidden, when its memberOf returned nothing.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .PARAMETER Entry
    The entry of the principal in the index of Get-MtAnssiAdDirectoryIndex.

    .EXAMPLE
    Get-MtAnssiAdMembershipDoubt -Context $context -Entry $entry

    Returns '' or the reason, which is not escaped.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [object] $Context,

        [Parameter(Mandatory)]
        [object] $Entry
    )

    $gap = $Context.TrustGap
    $unlisted = @($gap.Blind) + @($gap.Hiding)
    $hidden = $unlisted + @($gap.NoSid)
    if ($hidden.Count -eq 0) { return '' }
    try {
        $own = Get-MtAnssiAdOwnMembership -Entry $Entry -Context $Context
    } catch {
        $message = ConvertTo-MtAnssiAdOneLine -Text $_.Exception.Message -MaxLength 200
        return "Its groups could not be read ($message), so it may be in: " +
        (Join-MtAnssiAdName -Name $hidden)
    }
    $named = @($gap.Blind | Where-Object { $_ -in $own.Group })
    if ($named.Count -gt 0) {
        return 'It belongs to this member of a privileged group, which was not collected: ' +
        (Join-MtAnssiAdName -Name $named)
    }
    if ($own.Known -and ($own.Shown -or $unlisted.Count -eq 0)) { return '' }
    return 'Its primary group, its memberOf attribute or a group above it was not returned in ' +
    "full, so it may be in one of these: $(Join-MtAnssiAdName -Name $hidden)"
}

function Get-MtAnssiAdNarrowMemberMap {
    <#
    .SYNOPSIS
    Copies the member map without the groups that stand for ordinary accounts.

    .DESCRIPTION
    A walk with this map (Get-MtAnssiAdGroupReach) stops at Domain Users and the like
    (Test-MtAnssiAdBroadSid) and returns them as unresolved, so it reaches an account only by a
    path without such a group.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount, with MemberMap and Index.

    .EXAMPLE
    Get-MtAnssiAdNarrowMemberMap -Privileged $privileged

    Returns the new map; the one in $privileged does not change.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)]
        [object] $Privileged
    )

    $map = $Privileged.MemberMap.Clone()
    foreach ($dn in $Privileged.MemberMap.Keys) {
        if (Test-MtAnssiAdBroadSid -Sid ([string]$Privileged.Index.ByDn[$dn].Sid)) {
            $map.Remove($dn)
        }
    }
    return $map
}

function Test-MtAnssiAdSecurityGroupCandidate {
    <#
    .SYNOPSIS
    Returns whether a group member should be queried as a nested security group.

    .DESCRIPTION
    Rejects members without a SID, members whose objectClass is known and does not include
    group, and groups whose groupType lacks the security-enabled flag (0x80000000).

    .PARAMETER Member
    The member object returned by Get-MtAnssiAdGroupMember.

    .EXAMPLE
    Test-MtAnssiAdSecurityGroupCandidate -Member $member

    Returns $true when the member may be a security group, $false otherwise.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [object] $Member
    )

    if (-not $Member.Sid) { return $false }
    if ($Member.ObjectClass -and $Member.ObjectClass -notcontains 'group') { return $false }
    if ($null -ne $Member.GroupType -and
        ([int64]$Member.GroupType -band 0x80000000L) -eq 0) {
        return $false
    }
    return $true
}

function Get-MtAnssiAdNestedGroupMember {
    <#
    .SYNOPSIS
    Expands nested group members starting from direct members of a group.

    .DESCRIPTION
    Walks nested groups breadth-first using Get-MtAnssiAdGroupMember, tracking visited
    group SIDs and distinguished names in HashSet[string] collections to prevent infinite
    loops on cyclic group memberships. A nested lookup that fails counts as incomplete and
    does not discard the members other branches already proved: the walk goes on with the
    rest of the queue. Returns Member (all discovered direct and nested members), Incomplete
    and Error (the first failed lookup's message, or $null).

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .PARAMETER RootSid
    The SID of the root group whose direct members are being expanded.

    .PARAMETER RootDn
    The distinguished name of the root group.

    .PARAMETER DirectMember
    The direct members returned by Get-MtAnssiAdGroupMember for the root group.

    .EXAMPLE
    Get-MtAnssiAdNestedGroupMember -Evidence $ev -RootSid 'S-1-5-32-554' -RootDn $dn `
        -DirectMember $m

    Returns all direct and nested members of the group.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $Evidence,

        [Parameter(Mandatory)]
        [string] $RootSid,

        [Parameter(Mandatory)]
        [string] $RootDn,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $DirectMember
    )

    $comparer = [System.StringComparer]::OrdinalIgnoreCase
    $visitedSids = [System.Collections.Generic.HashSet[string]]::new($comparer)
    $visitedDns = [System.Collections.Generic.HashSet[string]]::new($comparer)
    $null = $visitedSids.Add($RootSid)
    $null = $visitedSids.Add('S-1-5-7')
    $null = $visitedDns.Add($RootDn)

    $allMembers = [System.Collections.Generic.List[object]]::new()
    $queue = [System.Collections.Generic.Queue[object]]::new()
    foreach ($member in $DirectMember) {
        $allMembers.Add($member)
        $queue.Enqueue($member)
    }

    $incomplete = $false
    $errorText = $null
    while ($queue.Count -gt 0) {
        $current = $queue.Dequeue()
        if (-not (Test-MtAnssiAdSecurityGroupCandidate -Member $current)) { continue }
        if (-not $visitedSids.Add($current.Sid)) { continue }
        try {
            $nested = Get-MtAnssiAdGroupMember -Evidence $Evidence -Sid $current.Sid
        } catch {
            $incomplete = $true
            if (-not $errorText) {
                $errorText = ([string]$_.Exception.Message -replace '\s+', ' ').Trim()
            }
            continue
        }
        if ($null -eq $nested) {
            # A member known to be a group but not found by its SID: the identity may not be
            # able to read the group object, so its members are not proven absent.
            if (@($current.ObjectClass) -contains 'group') { $incomplete = $true }
            continue
        }
        if ($visitedDns.Add($nested.DistinguishedName)) {
            $childIncomplete = Expand-MtAnssiAdNestedGroupChild -Group $nested `
                -AllMembers $allMembers -Queue $queue
            $incomplete = $incomplete -or $childIncomplete
        }
    }

    return [pscustomobject]@{
        Member     = @($allMembers)
        Incomplete = $incomplete
        Error      = $errorText
    }
}

function Get-MtAnssiAdOwnMembership {
    <#
    .SYNOPSIS
    Reads which groups a principal is in from its own side, up through its groups.

    .DESCRIPTION
    Reads the memberOf attribute of the principal, then of the groups it names and of its primary
    group, until no new group appears. Returns Group, the distinguished names, Known and Shown.

    Known is true when the primary group of an account, and every group found on the way up, is in
    the index with its SID: only then is it sure which groups these are.

    Shown is true when the memberOf of the principal itself returned at least one group. Active
    Directory returns an attribute that the identity cannot read as if it had no value (MS-ADTS
    3.1.1.4.3), so an empty one proves nothing. A group above whose memberOf is empty is taken as
    being in no other group.

    .PARAMETER Entry
    The entry of the principal in the index of Get-MtAnssiAdDirectoryIndex.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .EXAMPLE
    (Get-MtAnssiAdOwnMembership -Entry $entry -Context $context).Group

    Returns the names of the groups.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $Entry,

        [Parameter(Mandatory)]
        [object] $Context
    )

    $seen = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    $own = [string]$Entry.Item.DistinguishedName
    $index = $Context.Privileged.Index
    $primary = $index.BySid["$($Context.DomainSid)-$($Entry.PrimaryGroupId)"]
    $isShown = $false
    $next = @(@($own, [string]$primary.Item.DistinguishedName) | Where-Object { $_ })
    while ($next.Count -gt 0) {
        $found = foreach ($row in Search-MtAnssiAdLdapByDn -Evidence $Context.Evidence `
                -DistinguishedName $next -Attribute 'memberOf') {
            $parent = @($row.Attribute['memberOf'] | Where-Object { $_ })
            if ($row.DistinguishedName -eq $own -and $parent.Count -gt 0) { $isShown = $true }
            $parent
        }
        $next = @($found | Where-Object { $_ -and $seen.Add($_) })
    }
    $unknown = @($seen | Where-Object { -not $index.ByDn[$_].Sid })
    $isKnown = $unknown.Count -eq 0 -and ($primary -or $Entry.Kind -eq 'Group')
    return [pscustomobject]@{
        Known = [bool]$isKnown; Shown = $isShown; Group = [string[]]@($seen) }
}

function Get-MtAnssiAdPrimaryGroupAssessment {
    <#
    .SYNOPSIS
    Compares the primary group of computer accounts with the default of their type.

    .DESCRIPTION
    Returns one object for each computer account, with the default values for its type, whether
    it could be assessed, and whether it deviates from the default.

    Defaults: computer accounts 515 (Domain Computers), writable domain controllers 516 (Domain
    Controllers), read-only domain controllers 521 (Read-only Domain Controllers). The type comes
    from userAccountControl only: PARTIAL_SECRETS_ACCOUNT (0x04000000) makes a read-only domain
    controller, SERVER_TRUST_ACCOUNT (0x2000) a writable one. The primary group cannot give the
    type, since it is the value under test.

    An account is returned with Assessed false and IsDeviation $null when its primary group ID was
    not read, or when its userAccountControl was not read (see
    ConvertTo-MtAnssiAdUserAccountControl) and its primary group is one of the three defaults. An
    account of unknown type with any other primary group deviates whatever its type, so it is
    assessed and gets the type Unknown.

    User accounts are assessed by Get-MtAnssiAdUserPrimaryGroupAssessment.

    .PARAMETER Computer
    The computer accounts, as collected for the Computers category.

    .PARAMETER UnknownDefault
    The primary groups that can be right for an account of unknown type. The default is that of
    the computers; for accounts that may also be users, add 513 and 514.

    .EXAMPLE
    Get-MtAnssiAdPrimaryGroupAssessment -Computer $computers | Where-Object IsDeviation

    Returns the computer accounts whose primary group is not the default of their type.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Computer,

        [int[]] $UnknownDefault = @(515, 516, 521)
    )

    $expectedByType = [ordered]@{
        Computer                 = @(515)
        DomainController         = @(516)
        ReadOnlyDomainController = @(521)
        Unknown                  = $UnknownDefault
    }

    $assessed = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $Computer) {
        if ($null -eq $item) { continue }

        $flags = ConvertTo-MtAnssiAdUserAccountControl -Value $item.UserAccountControl
        $type = if ($null -eq $flags) { 'Unknown' }
        elseif (($flags -band 0x04000000) -ne 0) { 'ReadOnlyDomainController' }
        elseif (($flags -band 0x2000) -ne 0) { 'DomainController' }
        else { 'Computer' }
        $expected = $expectedByType[$type]

        $groupId = 0
        $isDeviation = $null
        if ([int]::TryParse([string]$item.PrimaryGroupId, [ref]$groupId)) {
            $isDeviation = $expected -notcontains $groupId
        } else {
            $groupId = $null
        }
        # An unknown type with a default group could be right or wrong: it is not assessed.
        if ("${type}:$isDeviation" -eq 'Unknown:False') { $isDeviation = $null }

        $assessed.Add([PSCustomObject]@{
                DistinguishedName = $item.DistinguishedName
                Name              = $item.Name
                Type              = $type
                Enabled           = $item.Enabled
                PrimaryGroupId    = $groupId
                Expected          = ($expected -join ' or ')
                IsDeviation       = $isDeviation
                Assessed          = $null -ne $isDeviation
            })
    }

    return $assessed.ToArray()
}

function Get-MtAnssiAdPrimaryGroupMap {
    <#
    .SYNOPSIS
    Builds a lookup from group SID to group name for resolving primary group IDs.

    .DESCRIPTION
    Reads the domain SID, forest root status, and collected groups from the Maester AD state and
    returns a hashtable with DomainSid, BySid, and IsForestRoot. The forest root is read from
    the Domain object itself (its Forest property names the forest root domain, DNSRoot this
    domain), so no separate Forest category is needed; the Forest category's RootDomain is only
    a fallback. Missing Domain or Groups entries are tolerated so callers never skip when group
    names cannot be resolved.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .EXAMPLE
    $map = Get-MtAnssiAdPrimaryGroupMap -State $adState

    Returns a hashtable with DomainSid, BySid, and IsForestRoot.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [AllowNull()]
        [object] $State
    )

    $domainSid = if ($null -ne $State -and $null -ne $State.Domain) {
        Get-MtAnssiAdDomainSid -Domain $State.Domain
    }
    $rootDomain = ''
    if ($null -ne $State -and $null -ne $State.Domain) {
        $rootDomain = [string]$State.Domain.Forest
    }
    if (-not $rootDomain -and $null -ne $State -and $null -ne $State.Forest) {
        $rootDomain = [string]$State.Forest.RootDomain
    }
    $dnsRoot = if ($null -ne $State -and $null -ne $State.Domain) {
        [string]$State.Domain.DNSRoot
    }
    $isForestRoot = [bool]($rootDomain -and $dnsRoot -and ($rootDomain -eq $dnsRoot))
    $bySid = @{}
    foreach ($group in @($State.Groups)) {
        if ($null -eq $group) { continue }
        $sid = ConvertFrom-MtAnssiAdSidValue -Value $group.Sid
        $name = @($group.Name, $group.SamAccountName).Where({ $_ }, 'First')[0]
        if ($sid -and $name) { $bySid[$sid] = [string]$name }
    }
    return @{ DomainSid = $domainSid; BySid = $bySid; IsForestRoot = $isForestRoot }
}

function Get-MtAnssiAdPrimaryGroupScope {
    <#
    .SYNOPSIS
    Assesses the primary group of the computer and user accounts for ANSSI-AD-031 and 061, and
    describes what was assessed.

    .DESCRIPTION
    The computers come from Maester's collection (the Computers category of the state). Maester
    does not collect the primaryGroupID of users, so the users are read by the pack itself with
    Get-MtAnssiAdDirectUser. Both are assessed against the default of their type. That read also
    finds accounts that hide their class; those that Maester did not return are assessed too
    (Get-MtAnssiAdUncollectedPrimaryGroup).

    Returns:
    - Assessment: every account, from Get-MtAnssiAdPrimaryGroupAssessment and
      Get-MtAnssiAdUserPrimaryGroupAssessment.
    - Accounts: what was assessed, for the result, such as '120 accounts (20 computer, 100 user)',
      or '20 computer accounts' when the users were not read.
    - Detail: the number and the names of the accounts that could not be assessed, if any, the
      gap of List Object mode, then how the users were read or why they were not assessed.
    - Limit: what the read cannot show, for a passing result.
    - Complete: true only when the users were read, every account was assessed and List Object
      mode is known to be off. A test must not pass when it is false.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Computers and Configuration
    categories.

    .EXAMPLE
    $scope = Get-MtAnssiAdPrimaryGroupScope -State $adState

    Returns the assessment of every account and the sentences for the test result.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $State
    )

    $read = Get-MtAnssiAdDirectUser -State $State
    $users = @(Get-MtAnssiAdUserPrimaryGroupAssessment -User $read.User)
    $uncollected = @(Get-MtAnssiAdUncollectedPrimaryGroup -Account $read.Other `
            -Collected $State.Computers)
    $untyped = @($uncollected.Where({ $_.Untyped }) | ForEach-Object { $_.Assessment })
    $computers = @(Get-MtAnssiAdPrimaryGroupAssessment -Computer $State.Computers) +
    @($uncollected.Where({ -not $_.Untyped }) | ForEach-Object { $_.Assessment })
    $assessment = $computers + $users + $untyped
    $unassessed = @($assessment.Where({ -not $_.Assessed }))

    $accounts = "$($computers.Count) computer accounts"
    if ($assessment.Count -gt $computers.Count) {
        $unknown = if ($untyped.Count -gt 0) { ", $($untyped.Count) of unknown type" } else { '' }
        $accounts = "$($assessment.Count) accounts ($($computers.Count) computer, " +
        "$($users.Count) user$unknown)"
    }
    $listObject = Get-MtAnssiAdListObjectGap -State $State
    $gap = ''
    if ($unassessed.Count -gt 0) {
        $gap = "$($unassessed.Count) of $($assessment.Count) accounts could not be assessed " +
        "($(Format-MtAnssiAdObjectName -InputObject $unassessed)): their primaryGroupID, or the " +
        'userAccountControl or class that gives the expected value, was not read.'
    }
    $limit = 'An account that hides its class and also its primary group or its account type ' +
    "from the identity can go unnoticed. $(Get-MtAnssiAdListContentsLimit) $($listObject.Note)"

    return [pscustomobject]@{
        Assessment = $assessment
        Accounts   = $accounts
        Detail     = @($gap, $listObject.Gap, $read.Note).Where({ $_ }) -join ' '
        Limit      = $limit.Trim()
        Complete   = -not $gap -and -not $listObject.Gap -and $null -ne $read.User
    }
}

function Get-MtAnssiAdProtectedGroupMember {
    <#
    .SYNOPSIS
    Lists the privileged accounts that are members of a privileged group through member links.

    .DESCRIPTION
    Every privileged group of ANSSI is also a group that AdminSDHolder protects (Microsoft,
    "Appendix C: Protected Accounts and Groups in Active Directory"), and Active Directory sets
    adminCount to 1 on the accounts that are members of one, directly or through nested
    groups. Returns the privileged accounts of Get-MtAnssiAdPrivilegedAccount that are reached
    through at least one member link; an account reached only through its primary group is left
    out, since the protection follows the member attribute.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .EXAMPLE
    Get-MtAnssiAdProtectedGroupMember -Privileged $privileged

    Returns the accounts, each with DistinguishedName, Kind, Item, Group and Link.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [object] $Privileged
    )

    return @($Privileged.Account | Where-Object { $_.Link -contains 'Member' })
}

function Get-MtAnssiAdSystemGroupMember {
    <#
    .SYNOPSIS
    Finds who is in a group that may be Key Admins or Enterprise Key Admins.

    .DESCRIPTION
    These two groups do not exist in older domains, so nothing can be said when neither shows
    up. But when one is not found by its SID and a group made by Windows was returned without
    its SID, this group may be the one. A group counts as made by Windows when its
    isCriticalSystemObject attribute is true, which only the system can set, or when it has the
    default account name of one of the two. An ordinary group that hides its SID does not count:
    its owner could otherwise cast doubt on any account by adding it.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount, after Add-MtAnssiAdPackReadGroup.

    .EXAMPLE
    Get-MtAnssiAdSystemGroupMember -Privileged $privileged

    Returns Name, a hashtable from the SID of each member to the name of the group, and
    Unresolved, the distinguished names of the members that were not collected or have no SID.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $Privileged
    )

    $found = [pscustomobject]@{ Name = @{}; Unresolved = @() }
    $index = $Privileged.Index
    $absent = @(526, 527 | Where-Object { -not $index.BySid["$($Privileged.DomainSid)-$_"] })
    if ($absent.Count -eq 0) { return $found }
    $group = @($index.NoSidGroup | Where-Object { -not $_.Sid -and
            ($_.Item.IsCriticalSystemObject -eq $true -or
            $_.Item.SamAccountName -in 'Key Admins', 'Enterprise Key Admins') })
    if ($group.Count -eq 0) { return $found }

    $map = Get-MtAnssiAdNarrowMemberMap -Privileged $Privileged
    foreach ($item in $group) {
        $reach = Get-MtAnssiAdGroupReach -GroupDn ([string]$item.Item.DistinguishedName) `
            -MemberMap $map -Index $index
        $member = @($reach.Account.Entry) + @($reach.Group | ForEach-Object { $index.ByDn[$_] })
        $named, $bare = @($member | Where-Object { $_ -and $_ -ne $item }).Where({
                $_.Sid }, 'Split')
        foreach ($entry in $named) { $found.Name[$entry.Sid] = [string]$item.Item.Name }
        $found.Unresolved += @($bare | ForEach-Object { [string]$_.Item.DistinguishedName }) +
        @($reach.Unresolved | Where-Object { -not $index.ByDn[$_] })
    }
    return $found
}

function Get-MtAnssiAdUncollectedGroupMember {
    <#
    .SYNOPSIS
    Returns the group members that Maester did not collect, without those that are trusted.

    .DESCRIPTION
    Such a member may be privileged, for example in another domain, so it is uncertain. A foreign
    security principal carries its SID in its name (Resolve-MtAnssiAdSid): Authenticated Users and
    other principals that stand for ordinary accounts are certain, and trusted ones are left
    out. Any other member is shown by its distinguished name.

    .PARAMETER DistinguishedName
    The distinguished names of the members.

    .PARAMETER TrustedSid
    The SIDs whose rights are expected.

    .EXAMPLE
    Get-MtAnssiAdUncollectedGroupMember -DistinguishedName $reach.Unresolved -TrustedSid $trusted

    Returns one row per member with Member, Sid and Uncertain.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]] $DistinguishedName,

        [Parameter(Mandatory)]
        [System.Collections.Generic.HashSet[string]] $TrustedSid
    )

    foreach ($item in @(Resolve-MtAnssiAdSid -DistinguishedName $DistinguishedName -Lookup @{})) {
        $sid = if ($item.Sid) { $item.Sid } else { $item.DistinguishedName }
        if ($TrustedSid.Contains($sid)) { continue }
        [pscustomobject]@{
            Member    = $item.DistinguishedName
            Sid       = $sid
            Uncertain = -not (Test-MtAnssiAdBroadSid -Sid $sid)
        }
    }
}

function Get-MtAnssiAdUncollectedMember {
    <#
    .SYNOPSIS
    Returns the users the pack read in a privileged group that Maester did not return.

    .DESCRIPTION
    The pack reads the users itself, and can run as another identity than the credential Maester
    was given, so it can see a user that Maester could not read. Such a user, when its primary
    group is one of the groups walked, is privileged but has no data to judge. Returns one object
    for each that is not among the unresolved members yet, with DistinguishedName and Group, to
    add to them, which makes the list of privileged accounts incomplete. A user whose primary
    group was not read is counted by Measure-MtAnssiAdUnknownPrimaryUser. A user missing from the
    other side, collected by Maester but not read by the pack, counts as a user whose primary
    group was not read.

    .PARAMETER Result
    The result object of Get-MtAnssiAdPrivilegedAccount, with Index, PrimaryGroup, Group,
    Unresolved and DomainSid.

    .EXAMPLE
    Get-MtAnssiAdUncollectedMember -Result $result

    Returns the users, or nothing.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [object] $Result
    )

    $nameBySid = @{}
    foreach ($dn in $Result.Group) {
        $entry = $Result.Index.ByDn[$dn]
        if ($entry.Sid) { $nameBySid[$entry.Sid] = [string]$entry.Item.Name }
    }
    $reported = @($Result.Unresolved | ForEach-Object { $_.DistinguishedName })
    foreach ($dn in $Result.PrimaryGroup.Keys) {
        $name = $nameBySid["$($Result.DomainSid)-$($Result.PrimaryGroup[$dn])"]
        if ($name -and -not $Result.Index.ByDn.ContainsKey($dn) -and $dn -notin $reported) {
            [pscustomobject]@{ DistinguishedName = $dn; Group = @($name) }
        }
    }
}

function Get-MtAnssiAdUncollectedPrimaryGroup {
    <#
    .SYNOPSIS
    Assesses the primary group of computers, and of accounts of unknown type, that only the pack
    read.

    .DESCRIPTION
    Maester collects the computers by their class, so it misses one that hides its class. Returns
    for each account that is not among the collected computers its Assessment
    (Get-MtAnssiAdPrimaryGroupAssessment), and Untyped, true when nothing shows whether it is a
    user or a computer.

    .PARAMETER Account
    The rows in Other of Get-MtAnssiAdDirectUser, with Type Computer or Unknown.

    .PARAMETER Collected
    The computer accounts, as collected for the Computers category.

    .EXAMPLE
    Get-MtAnssiAdUncollectedPrimaryGroup -Account $read.Other -Collected $adState.Computers

    Returns nothing in a domain where no account hides its class.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [object[]] $Account,

        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [object[]] $Collected
    )

    $known = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($computer in $Collected) { $null = $known.Add([string]$computer.DistinguishedName) }

    $computerDefault = 515, 516, 521
    foreach ($item in $Account) {
        if ($known.Contains([string]$item.DistinguishedName)) { continue }
        $untyped = $item.Type -eq 'Unknown'
        $flags = ConvertTo-MtAnssiAdUserAccountControl -Value $item.UserAccountControl
        $row = [pscustomobject]@{
            DistinguishedName  = $item.DistinguishedName
            Name               = @($item.Name, $item.DistinguishedName).Where({ $_ }, 'First')[0]
            Enabled            = if ($null -eq $flags) { $null } else { ($flags -band 0x2) -eq 0 }
            PrimaryGroupId     = $item.PrimaryGroupId
            UserAccountControl = $flags
        }
        # Without a type, the flags say nothing either: the assessment must not read them as a
        # computer.
        $default = $computerDefault
        if ($untyped) {
            $row.UserAccountControl = $null
            $default = @(513, 514) + $computerDefault
        }
        [pscustomobject]@{
            Untyped    = $untyped
            Assessment = Get-MtAnssiAdPrimaryGroupAssessment -Computer $row -UnknownDefault $default
        }
    }
}

function Get-MtAnssiAdUnreadCoreGroup {
    <#
    .SYNOPSIS
    Returns Administrators and Domain Admins when the read returned them without members.

    .DESCRIPTION
    Active Directory leaves out an attribute the identity cannot read, so a group returned
    without member is either empty or unreadable. Most privileged groups are empty by default,
    and are taken as empty. Administrators and Domain Admins are not: they always hold the
    built-in Administrator account or Domain Admins unless an administrator removed them, so a
    missing member list there more likely means the identity cannot read it. Returns one object
    per such group, with DistinguishedName and Group (its name), to add to the unresolved
    members, which makes the list of privileged accounts incomplete. Schema Admins and Enterprise
    Admins are left out: ANSSI asks that they be empty (Get-MtAnssiAdEmptyForestGroupNote).

    .PARAMETER Result
    The result object of Get-MtAnssiAdPrivilegedAccount, with Index, NoMember and DomainSid.

    .EXAMPLE
    Get-MtAnssiAdUnreadCoreGroup -Result $result

    Returns the groups, or nothing.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [object] $Result
    )

    if ($null -eq $Result.NoMember) { return @() }
    foreach ($sid in 'S-1-5-32-544', "$($Result.DomainSid)-512") {
        $entry = $Result.Index.BySid[$sid]
        $dn = [string]$entry.Item.DistinguishedName
        if ($dn -and $Result.NoMember.Contains($dn)) {
            [pscustomobject]@{ DistinguishedName = $dn; Group = @([string]$entry.Item.Name) }
        }
    }
}

function Get-MtAnssiAdUnseenPrimaryGroup {
    <#
    .SYNOPSIS
    Adds the accounts whose primary group is one of some groups that the run did not search for.

    .DESCRIPTION
    The run reads the users by their class and searches for the primary groups of the groups that
    it walked. For a group found later, an account that hides its class is still missing. This
    searches for the accounts of the given groups by primaryGroupID alone
    (Search-MtAnssiAdPrimaryMember). A group whose SID was not read is left out.

    Returns a copy of PrimaryGroup with these accounts. The table that the other checks of the
    run share is not changed. Throws when the search fails.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .PARAMETER Entry
    The index entries of the groups, with Item and Sid.

    .EXAMPLE
    Get-MtAnssiAdUnseenPrimaryGroup -Context $context -Entry $entry

    Returns a hashtable from distinguished names to primary group IDs.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)]
        [object] $Context,

        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [object[]] $Entry
    )

    $group = @(foreach ($item in $Entry) {
            [pscustomobject]@{
                DistinguishedName = [string]$item.Item.DistinguishedName
                Sid               = [pscustomobject]@{ Value = $item.Sid }
            }
        })
    $state = [pscustomobject]@{
        Domain           = [pscustomobject]@{
            DomainSID = [pscustomobject]@{ Value = $Context.DomainSid } }
        Groups           = $group
        ProtocolEvidence = $Context.Evidence
    }
    $primaryGroup = $Context.Privileged.PrimaryGroup.Clone()
    foreach ($row in Search-MtAnssiAdPrimaryMember -State $state `
            -GroupDn @($group.DistinguishedName)) {
        $dn = $row.DistinguishedName
        if ($null -eq $primaryGroup[$dn]) { $primaryGroup[$dn] = $row.PrimaryGroupId }
    }
    return $primaryGroup
}

function Get-MtAnssiAdUserPrimaryGroupAssessment {
    <#
    .SYNOPSIS
    Compares the primary group of user accounts with the default for users.

    .DESCRIPTION
    Returns one object for each user account, in the shape of Get-MtAnssiAdPrimaryGroupAssessment:
    Type User, the expected values, whether it could be assessed, and whether it deviates.

    Defaults: 513 (Domain Users) and 514 (Domain Guests) for every user, as ANSSI and Microsoft
    Defender for Identity list them. The enabled state comes from the ACCOUNTDISABLE flag (0x2) of
    userAccountControl.

    A user is returned with Assessed false and IsDeviation $null only when its primary group ID
    was not read: that value is never guessed. Every row given here is a user, so the expected
    group does not depend on userAccountControl; when that value was not read (see
    ConvertTo-MtAnssiAdUserAccountControl) the user is still assessed and Enabled is $null. A
    user whose name was not read gets its distinguished name as Name.

    .PARAMETER User
    The user rows returned by Get-MtAnssiAdDirectUser.

    .EXAMPLE
    Get-MtAnssiAdUserPrimaryGroupAssessment -User $read.User | Where-Object IsDeviation

    Returns the user accounts whose primary group is neither 513 nor 514.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $User
    )

    $expected = @(513, 514)
    $assessed = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $User) {
        if ($null -eq $item) { continue }

        $flags = ConvertTo-MtAnssiAdUserAccountControl -Value $item.UserAccountControl
        $groupId = 0
        if (-not [int]::TryParse([string]$item.PrimaryGroupId, [ref]$groupId)) { $groupId = $null }
        $enabled = if ($null -eq $flags) { $null } else { ($flags -band 0x2) -eq 0 }
        $isDeviation = $null
        if ($null -ne $groupId) {
            $isDeviation = $expected -notcontains $groupId
        }

        $assessed.Add([PSCustomObject]@{
                DistinguishedName = $item.DistinguishedName
                Name              = @($item.Name, $item.DistinguishedName).Where({ $_ }, 'First')[0]
                Type              = 'User'
                Enabled           = $enabled
                PrimaryGroupId    = $groupId
                Expected          = ($expected -join ' or ')
                IsDeviation       = $isDeviation
                Assessed          = $null -ne $isDeviation
            })
    }

    return $assessed.ToArray()
}

function Measure-MtAnssiAdUnknownPrimaryUser {
    <#
    .SYNOPSIS
    Counts the users that only the pack read and whose primary group was not read.

    .DESCRIPTION
    Any of them could be privileged through its primary group, so the list of privileged accounts
    may be incomplete. The users that Maester collected are left out: the index already counts
    them (UnknownPrimaryGroup of Get-MtAnssiAdDirectoryIndex), and so are those already among the
    unresolved members. A user that only the pack read and
    whose primary group is known is handled by Get-MtAnssiAdUncollectedMember.

    .PARAMETER Result
    The result object of Get-MtAnssiAdPrivilegedAccount, with Index, PrimaryGroup and
    Unresolved.

    .EXAMPLE
    Measure-MtAnssiAdUnknownPrimaryUser -Result $result

    Returns the number of users.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory)]
        [object] $Result
    )

    $count = 0
    $groupId = 0
    $reported = @($Result.Unresolved | ForEach-Object { $_.DistinguishedName })
    foreach ($dn in $Result.PrimaryGroup.Keys) {
        if ($Result.Index.ByDn.ContainsKey($dn) -or $dn -in $reported) { continue }
        if (-not [int]::TryParse([string]$Result.PrimaryGroup[$dn], [ref]$groupId)) { $count++ }
    }
    return $count
}

function Merge-MtAnssiAdGroupMember {
    <#
    .SYNOPSIS
    Joins the members a group lists with those whose memberOf attribute names the group.

    .DESCRIPTION
    Active Directory returns an attribute the identity cannot read as if it did not exist
    (MS-ADTS 3.1.1.4.3), so the member attribute alone can miss members. Returns Member, the
    listed members followed by those found only by memberOf, each once without regard to case,
    and HiddenCount, the number of the latter: above 0, the group does not list every member to
    the identity, and others may be missing. The values are read in a plain loop: a member list
    can hold hundreds of thousands.

    .PARAMETER Listed
    The values of the member attribute of the group.

    .PARAMETER Found
    The distinguished names of the objects that a search for (memberOf=<group>) returned.

    .EXAMPLE
    Merge-MtAnssiAdGroupMember -Listed $row.Attribute['member'] -Found $rows.DistinguishedName

    Returns Member and HiddenCount.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [string[]] $Listed,

        [AllowNull()] [AllowEmptyCollection()]
        [string[]] $Found
    )

    $seen = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    $member = [System.Collections.Generic.List[string]]::new()
    foreach ($dn in $Listed) {
        if ($dn -and $seen.Add($dn)) { $member.Add($dn) }
    }
    $listedCount = $member.Count
    foreach ($dn in $Found) {
        if ($dn -and $seen.Add($dn)) { $member.Add($dn) }
    }
    return [pscustomobject]@{
        Member      = $member.ToArray()
        HiddenCount = $member.Count - $listedCount
    }
}

function Read-MtAnssiAdGroupMember {
    <#
    .SYNOPSIS
    Reads a group found by its SID with the pack's own search, or says why it was not read.

    .DESCRIPTION
    Wraps Get-MtAnssiAdGroupMember for the tests that judge the members of a built-in group.
    Returns Group (the group and its members, or $null), Unread, IsIncomplete, Note and Reason.

    Unread holds the members held in the domain whose SID was not read (the identity may lack
    read access to them). IsIncomplete is $true when there are any, or when the group does not list
    every member to the identity (its HiddenCount): a test that finds nothing wrong cannot pass
    then. Note is a markdown-safe text for the result: what is missing
    (Format-MtAnssiAdMemberGap), and how and as whom the group was read.

    Reason is a markdown-safe sentence to skip the test with when Group is $null:

    - Maester returned no details of its connection (no state, or no ProtocolEvidence);
    - the read failed: the error, on one line (Format-MtAnssiAdReadFailure);
    - no group has the SID: every domain holds the built-in groups, so the identity may lack read
      access;
    - with VerifyEmpty, the group shows no member and Confirm-MtAnssiAdEmptyGroup does not accept
      it as empty. Group is then $null. When it does, Note starts with its note.

    Each reason names the identity that read and ends with the note about a credential Maester
    was given, if any.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .PARAMETER Sid
    The SID of the group.

    .PARAMETER Name
    The group as the reason names it, for example
    'the Pre-Windows 2000 Compatible Access group (S-1-5-32-554)'.

    .PARAMETER VerifyEmpty
    Accept a group that shows no member only when the identity can read group membership.

    .EXAMPLE
    $read = Read-MtAnssiAdGroupMember -State $adState -Sid 'S-1-5-32-554' -Name $name

    Returns the group in $read.Group, or the reason to skip in $read.Reason.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $State,

        [Parameter(Mandatory)]
        [string] $Sid,

        [Parameter(Mandatory)]
        [string] $Name,

        [switch] $VerifyEmpty
    )

    $result = [pscustomobject]@{
        Group = $null; Unread = @(); IsIncomplete = $false; Note = $null; Reason = $null }
    $result.Reason = Get-MtAnssiAdMissingDataReason -State $State -Name 'ProtocolEvidence'
    if ($result.Reason) { return $result }

    $context = Get-MtAnssiAdReadContext -State $State
    try {
        $result.Group = Get-MtAnssiAdGroupMember -Evidence $State.ProtocolEvidence -Sid $Sid
    } catch {
        $result.Reason = (Format-MtAnssiAdReadFailure -Subject "The members of $Name" `
                -ErrorRecord $_ -SafeIdentity $context.SafeIdentity) + $context.CredentialNote
        return $result
    }
    if ($null -eq $result.Group) {
        $result.Reason = "The pack, reading as $($context.SafeIdentity), found no group with the " +
        "SID of $Name. Every domain holds it: the identity may lack read access." +
        $context.CredentialNote
        return $result
    }
    $check = $null
    if ($VerifyEmpty -and @($result.Group.Member).Count -eq 0) {
        $check = Confirm-MtAnssiAdEmptyGroup -State $State -Name $Name
        $result.Reason = $check.Reason
    }
    if ($result.Reason) {
        $result.Group = $null
        return $result
    }

    $result.Unread = @($result.Group.Member |
            Where-Object { $null -eq $_.Sid -and $_.IsInDomain })
    $gap = Format-MtAnssiAdMemberGap -HiddenCount $result.Group.HiddenCount `
        -UnreadCount $result.Unread.Count
    $result.IsIncomplete = $gap -ne ''
    $result.Note = "$($check.Note)$gap" + (Format-MtAnssiAdReadNote -Context $context `
            -Subject 'The group and its members')
    return $result
}

function Read-MtAnssiAdGroupMemberMap {
    <#
    .SYNOPSIS
    Reads the members of every group and the primary group of every user, once per run.

    .DESCRIPTION
    Maester does not collect the member attribute of the groups or the primaryGroupID of the
    users, and the privileged accounts need both. This reads them with the pack's own searches
    (Search-MtAnssiAdLdap for (objectClass=group) with member, read in ranges to its end, and
    Search-MtAnssiAdLdapUser), as the identity running Maester. For the privileged groups,
    Protected Users (Get-MtAnssiAdWalkRoot) and every group nested in them, it adds the members
    that only a search for memberOf finds (Expand-MtAnssiAdGroupMember).

    A search by class misses an object that hides its class. A hidden member of a privileged group
    is still named by the group and stays unresolved; a hidden group that no such group names
    makes nobody privileged. Two cases would leave no trace, and are searched without the class:
    the accounts whose primary group is one of these groups (Search-MtAnssiAdPrimaryMember, added
    to PrimaryGroup), and Key Admins and Enterprise Key Admins (Search-MtAnssiAdKeyAdminGroup, in
    KeyAdmin).

    Returns Member, a hashtable from the distinguished name of each group to its members (an
    empty list for a group without members), and PrimaryGroup, a hashtable from the
    distinguished name of each user to its primaryGroupID ($null when it was not read), and
    NoMember, the groups returned without a member attribute for which memberOf found no member
    either: Active Directory leaves out an attribute the identity cannot read, so such a group is
    empty or unreadable. HiddenCount gives, for each group read by memberOf, the number of
    members it did not list. Keys ignore case.

    The result is kept for the run in a variable of the pack's module, with the
    ProtocolEvidence object it was read for. A later call with the same object (the same
    connection: Maester returns the same object while its categories stay cached) gets the kept
    result; any other object, as after Connect-Maester or Clear-MtADCache, reads again. A read
    that fails throws and keeps nothing.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Domain and Groups categories; its
    ProtocolEvidence gives the connection.

    .EXAMPLE
    $map = Read-MtAnssiAdGroupMemberMap -State $adState

    Returns the members of each group in $map.Member and the primary groups in
    $map.PrimaryGroup.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $State
    )

    $evidence = $State.ProtocolEvidence
    $cache = $script:MtAnssiAdMemberCache
    if ($null -ne $cache -and $null -ne $evidence -and
        [object]::ReferenceEquals($cache.Evidence, $evidence)) {
        Write-Verbose 'Group members and primary groups taken from this run.'
        return $cache.Data
    }

    $groups = @(Search-MtAnssiAdLdap -Evidence $evidence -Filter '(objectClass=group)' `
            -Attribute 'member')
    $users = @(Search-MtAnssiAdLdapUser -Evidence $evidence)

    $member = ConvertTo-MtAnssiAdGroupMemberTable -Row $groups
    $hidden = Expand-MtAnssiAdGroupMember -Evidence $evidence -MemberMap $member `
        -GroupDn @(Get-MtAnssiAdWalkRoot -State $State)
    $noMember = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@(Get-MtAnssiAdGroupWithoutMember -Row $groups -MemberMap $member),
        [System.StringComparer]::OrdinalIgnoreCase)
    $primaryGroup = @{}
    foreach ($row in $users) {
        if ($null -ne $row) { $primaryGroup[[string]$row.DistinguishedName] = $row.PrimaryGroupId }
    }

    $walked = [string[]]@($hidden.Keys)
    foreach ($row in Search-MtAnssiAdPrimaryMember -State $State -GroupDn $walked) {
        $dn = $row.DistinguishedName
        if ($null -eq $primaryGroup[$dn]) { $primaryGroup[$dn] = $row.PrimaryGroupId }
    }

    $data = [pscustomobject]@{
        Member = $member; PrimaryGroup = $primaryGroup; NoMember = $noMember
        HiddenCount = $hidden; KeyAdmin = @(Search-MtAnssiAdKeyAdminGroup -State $State)
    }
    $script:MtAnssiAdMemberCache = [pscustomobject]@{ Evidence = $evidence; Data = $data }
    Write-Verbose "Read the members of $($member.Count) groups and $($primaryGroup.Count) users."
    return $data
}

function Read-MtAnssiAdMemberReference {
    <#
    .SYNOPSIS
    Reads with their SIDs the members of the privileged groups that hold one of the given members.

    .DESCRIPTION
    Reads the member attribute again (Search-MtAnssiAdDnReference), only of the groups walked
    whose list holds at least one of the names. Throws when a search fails.

    .PARAMETER Result
    The result object of Get-MtAnssiAdPrivilegedAccount, with Group and MemberMap.

    .PARAMETER Member
    The distinguished names to look for.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .EXAMPLE
    Read-MtAnssiAdMemberReference -Result $result -Member $outside -Evidence $evidence

    Returns every member of these groups, each with DistinguishedName and Sid.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Result,
        [Parameter(Mandatory)] [string[]] $Member,
        [Parameter(Mandatory)] [object] $Evidence
    )

    $wanted = [System.Collections.Generic.HashSet[string]]::new(
        $Member, [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($group in $Result.Group) {
        if (-not $wanted.Overlaps([string[]]@($Result.MemberMap[$group]))) { continue }
        (Search-MtAnssiAdDnReference -Evidence $Evidence -SearchBase $group -Scope Base `
            -Filter '(objectClass=*)' -Attribute 'member').Reference
    }
}

function Resolve-MtAnssiAdPrimaryGroupName {
    <#
    .SYNOPSIS
    Resolves a primaryGroupID to its group name.

    .DESCRIPTION
    Looks up <DomainSid>-<PrimaryGroupId> in the group map built by
    Get-MtAnssiAdPrimaryGroupMap, falls back to well-known domain group RIDs when the group is
    absent or Groups was not collected, and returns 'Unknown' when it cannot be resolved.

    .PARAMETER PrimaryGroupId
    The primaryGroupID integer or text value.

    .PARAMETER GroupMap
    The lookup returned by Get-MtAnssiAdPrimaryGroupMap.

    .EXAMPLE
    Resolve-MtAnssiAdPrimaryGroupName -PrimaryGroupId 512 -GroupMap $map

    Returns 'Domain Admins'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [object] $PrimaryGroupId,

        [AllowNull()]
        [hashtable] $GroupMap
    )

    $id = 0
    if (-not [int]::TryParse([string]$PrimaryGroupId, [ref]$id)) { return 'Unknown' }

    if ($null -ne $GroupMap -and $GroupMap.DomainSid -and $GroupMap.BySid) {
        $sid = "$($GroupMap.DomainSid)-$id"
        if ($GroupMap.BySid.ContainsKey($sid)) { return $GroupMap.BySid[$sid] }
    }

    $wellKnown = @{
        498 = 'Enterprise Read-only Domain Controllers'
        512 = 'Domain Admins'
        513 = 'Domain Users'
        514 = 'Domain Guests'
        515 = 'Domain Computers'
        516 = 'Domain Controllers'
        517 = 'Cert Publishers'
        518 = 'Schema Admins'
        519 = 'Enterprise Admins'
        520 = 'Group Policy Creator Owners'
        521 = 'Read-only Domain Controllers'
        522 = 'Cloneable Domain Controllers'
        525 = 'Protected Users'
        526 = 'Key Admins'
        527 = 'Enterprise Key Admins'
        553 = 'RAS and IAS Servers'
        571 = 'Allowed RODC Password Replication Group'
        572 = 'Denied RODC Password Replication Group'
    }
    $forestRootOnly = @(498, 518, 519)
    $isForestRoot = $null -ne $GroupMap -and $GroupMap.IsForestRoot -eq $true
    if ($wellKnown.ContainsKey($id) -and ($isForestRoot -or $id -notin $forestRootOnly)) {
        return $wellKnown[$id]
    }
    return 'Unknown'
}

function Search-MtAnssiAdKeyAdminGroup {
    <#
    .SYNOPSIS
    Looks for Key Admins and Enterprise Key Admins by their SID when Maester did not return them.

    .DESCRIPTION
    These two privileged groups do not exist in older domains, so their absence means nothing. A
    group that hides its objectClass looks absent as well: no search by class finds it (MS-ADTS
    3.1.1.4.3). This searches by objectSid alone, only for those of the two that are not among the
    groups. Returns DistinguishedName and Sid of each one found. A group that hides its SID as
    well is not found; only an administrator of the domain can change its permissions.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Domain and Groups categories.

    .EXAMPLE
    Search-MtAnssiAdKeyAdminGroup -State $adState

    Returns nothing in a domain where Maester returned both, or that has none.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $State
    )

    $domainSid = [string]$State.Domain.DomainSID.Value
    if (-not $domainSid) { return }
    $known = @($State.Groups | ForEach-Object { [string]$_.Sid.Value })
    $absent = @("$domainSid-526", "$domainSid-527" | Where-Object { $_ -notin $known })
    if ($absent.Count -eq 0) { return }
    $term = $absent | ForEach-Object { "(objectSid=$(ConvertTo-MtAnssiAdSidFilter -Sid $_))" }
    foreach ($row in Search-MtAnssiAdLdap -Evidence $State.ProtocolEvidence `
            -Filter "(|$(-join $term))" -Attribute @() -BinaryAttribute 'objectSid') {
        $sid = ConvertFrom-MtAnssiAdSidValue -Value @($row.Attribute['objectSid'])[0]
        if ($sid -in $absent) {
            [pscustomobject]@{ DistinguishedName = [string]$row.DistinguishedName; Sid = $sid }
        }
    }
}

function Search-MtAnssiAdMemberOf {
    <#
    .SYNOPSIS
    Finds the direct members of several groups by the memberOf attribute of the members.

    .DESCRIPTION
    Searches the domain for the objects whose memberOf names one of the groups, with up to 100
    groups in one filter (Search-MtAnssiAdLdapByDn), and files each object under the groups its
    memberOf values name. Returns a hashtable, whose keys ignore case, from the distinguished
    name of each group to a list of members, empty when none was found. It throws when a search
    throws.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .PARAMETER GroupDn
    The distinguished names of the groups.

    .EXAMPLE
    Search-MtAnssiAdMemberOf -Evidence $adState.ProtocolEvidence -GroupDn $dns

    Returns @{ 'CN=Domain Admins,...' = @('CN=alice,...') }.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $Evidence,

        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [string[]] $GroupDn
    )

    $found = @{}
    foreach ($dn in $GroupDn) { $found[$dn] = [System.Collections.Generic.List[string]]::new() }
    $rows = Search-MtAnssiAdLdapByDn -Evidence $Evidence -DistinguishedName $GroupDn `
        -FilterAttribute 'memberOf' -Attribute 'memberOf'
    foreach ($row in $rows) {
        foreach ($dn in $row.Attribute['memberOf']) {
            if ($dn -and $found.ContainsKey($dn)) { $found[$dn].Add($row.DistinguishedName) }
        }
    }
    return $found
}

function Search-MtAnssiAdPrimaryMember {
    <#
    .SYNOPSIS
    Finds the accounts whose primary group is one of the given groups, whatever their class.

    .DESCRIPTION
    The users are read by their class, and an object that hides its objectClass is missed by such
    a search without a trace (MS-ADTS 3.1.1.4.3). The member attribute does not show a primary
    group either, so an account that is privileged only through it could hide. This searches by
    primaryGroupID alone. Returns DistinguishedName and PrimaryGroupId. An account that hides its
    primaryGroupID as well is not found.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Domain and Groups categories.

    .PARAMETER GroupDn
    The distinguished names of the groups. Those of which Maester did not return the SID, and the
    built-in groups, which cannot be a primary group, are left out.

    .EXAMPLE
    Search-MtAnssiAdPrimaryMember -State $adState -GroupDn $walked

    Returns the domain controllers, whose primary group is Domain Controllers, and others.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $State,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [string[]] $GroupDn
    )

    $wanted = [System.Collections.Generic.HashSet[string]]::new($GroupDn,
        [System.StringComparer]::OrdinalIgnoreCase)
    $start = "$($State.Domain.DomainSID.Value)-"
    $term = foreach ($group in $State.Groups) {
        $sid = [string]$group.Sid.Value
        if ($sid.StartsWith($start) -and $wanted.Contains([string]$group.DistinguishedName)) {
            "(primaryGroupID=$($sid.Substring($start.Length)))"
        }
    }
    for ($first = 0; $first -lt @($term).Count; $first += 100) {
        $batch = @($term)[$first..([Math]::Min($first + 100, @($term).Count) - 1)]
        foreach ($row in Search-MtAnssiAdLdap -Evidence $State.ProtocolEvidence `
                -Filter "(|$(-join $batch))" -Attribute 'primaryGroupID') {
            $value = @($row.Attribute['primaryGroupID'])[0]
            if (-not $value) { continue }
            [pscustomobject]@{
                DistinguishedName = [string]$row.DistinguishedName; PrimaryGroupId = $value }
        }
    }
}

function Select-MtAnssiAdGroupMember {
    <#
    .SYNOPSIS
    Keeps the values of member or memberOf that are groups of the lookup.

    .DESCRIPTION
    Takes the distinguished names of one attribute of a group: those of member give the groups it
    holds, those of memberOf the groups that hold it. A value is kept when the lookup holds it
    (hashtable keys ignore case, as the directory does). The graph helpers compare names without
    regard to case too, so a name written in another case is the same node.

    The values are read in a plain loop: a member list can hold hundreds of thousands of values,
    and a script block per value is several times slower.

    .PARAMETER Member
    The values of the member or of the memberOf attribute of the group.

    .PARAMETER Group
    A hashtable whose keys are the distinguished names of the groups.

    .EXAMPLE
    Select-MtAnssiAdGroupMember -Member $row.Attribute['member'] -Group $byDn

    Returns the distinguished names of the groups that are members of the group.

    .EXAMPLE
    Select-MtAnssiAdGroupMember -Member $row.Attribute['memberOf'] -Group $byDn

    Returns the distinguished names of the groups that the group is a member of.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [string[]] $Member,

        [Parameter(Mandatory)]
        [hashtable] $Group
    )

    $children = [System.Collections.Generic.List[string]]::new()
    foreach ($value in $Member) {
        if ($value -and $Group.ContainsKey($value)) {
            $children.Add($value)
        }
    }
    return $children.ToArray()
}

function Select-MtAnssiAdTokenMemberMap {
    <#
    .SYNOPSIS
    Limits a member map to the nested groups that enter the token of their members.

    .DESCRIPTION
    Only security groups enter an access token: an account that is in Protected Users through a
    distribution group does not get its protection. Returns a copy of the map in which a
    distribution group has no member, and from which a group whose type was not read is left out,
    so that Get-MtAnssiAdGroupReach returns it as Unresolved (Get-MtAnssiAdGroupTokenState).

    .PARAMETER MemberMap
    A hashtable from the distinguished name of each group to its members.

    .PARAMETER Index
    The index of Get-MtAnssiAdDirectoryIndex.

    .EXAMPLE
    Select-MtAnssiAdTokenMemberMap -MemberMap $privileged.MemberMap -Index $privileged.Index

    Returns the limited map; the given one is not changed.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [hashtable] $MemberMap,
        [Parameter(Mandatory)] [hashtable] $Index
    )

    $token = @{}
    foreach ($dn in $MemberMap.Keys) {
        $state = Get-MtAnssiAdGroupTokenState -Group $Index.ByDn[$dn].Item
        if ($state -eq 'Unknown') { continue }
        $token[$dn] = @()
        if ($state -eq 'Yes') { $token[$dn] = $MemberMap[$dn] }
    }
    return $token
}

function Test-MtAnssiAdRootPathGroup {
    <#
    .SYNOPSIS
    Tells whether a membership may be followed up through a group of the domain.

    .DESCRIPTION
    Only a group known to be a security group enters the access token of its members
    (Get-MtAnssiAdGroupTokenState), and a group of ordinary accounts (Test-MtAnssiAdBroadSid)
    never makes its members expected. Returns $false for any other group.

    .PARAMETER Entry
    The entry of the group in the index of Get-MtAnssiAdDirectoryIndex.

    .EXAMPLE
    Test-MtAnssiAdRootPathGroup -Entry $index.ByDn[$dn]

    Returns $false for a distribution group.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [object] $Entry
    )

    return (Get-MtAnssiAdGroupTokenState -Group $Entry.Item) -eq 'Yes' -and
    -not (Test-MtAnssiAdBroadSid -Sid ([string]$Entry.Sid))
}
