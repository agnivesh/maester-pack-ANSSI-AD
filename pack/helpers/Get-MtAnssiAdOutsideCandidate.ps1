function Get-MtAnssiAdOutsideCandidate {
    <#
    .SYNOPSIS
    Finds the members of the privileged groups that are not among the objects Maester returned.

    .DESCRIPTION
    Walks the groups of a privileged list (Group) and keeps each member whose distinguished name
    is not in the index of users, computers and groups. Returns a hashtable from the distinguished
    name of each such member to the names of the groups that list it.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount, with Group, MemberMap and Index.

    .EXAMPLE
    Get-MtAnssiAdOutsideCandidate -Privileged $privileged

    Returns the foreign security principals and the objects of other domains, with their groups.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [object] $Privileged
    )

    $groupsOf = @{}
    foreach ($groupDn in $Privileged.Group) {
        $name = [string]$Privileged.Index.ByDn[$groupDn].Item.Name
        foreach ($dn in $Privileged.MemberMap[$groupDn]) {
            if ($Privileged.Index.ByDn.ContainsKey([string]$dn)) { continue }
            $key = [string]$dn
            if (-not $groupsOf.ContainsKey($key)) { $groupsOf[$key] = @() }
            $groupsOf[$key] = @($groupsOf[$key]) + $name
        }
    }
    return $groupsOf
}
