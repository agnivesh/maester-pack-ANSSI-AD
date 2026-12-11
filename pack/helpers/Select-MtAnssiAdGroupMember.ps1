function Select-MtAnssiAdGroupMember {
    <#
    .SYNOPSIS
    Keeps the members of a group that are groups of the lookup, by their distinguished name.

    .DESCRIPTION
    Goes through the member values of one group in a plain loop: a member list can hold hundreds
    of thousands of values, and a script block per value is several times slower. A value is
    kept when the lookup holds it (hashtable keys ignore case, as the directory does). The graph
    helpers compare names without regard to case too, so a name written in another case is the
    same node.

    .PARAMETER Member
    The values of the member attribute of the group.

    .PARAMETER Group
    A hashtable whose keys are the distinguished names of the groups.

    .EXAMPLE
    Select-MtAnssiAdGroupMember -Member $row.Attribute['member'] -Group $byDn

    Returns the distinguished names of the member groups.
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
