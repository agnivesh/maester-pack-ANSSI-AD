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
