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
