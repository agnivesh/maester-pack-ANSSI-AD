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
