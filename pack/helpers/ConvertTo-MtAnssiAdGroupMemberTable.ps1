function ConvertTo-MtAnssiAdGroupMemberTable {
    <#
    .SYNOPSIS
    Turns the group rows of the pack's search into a table of their members.

    .DESCRIPTION
    Returns a hashtable, whose keys ignore case, from the distinguished name of each group to
    the array of its member values. A group whose member attribute was not returned, because it
    has no member, gets an empty array. Empty values are left out. The values are read in a
    plain loop: a member list can hold hundreds of thousands of values.

    .PARAMETER Row
    The rows returned by Search-MtAnssiAdLdap for (objectClass=group) with member.

    .EXAMPLE
    ConvertTo-MtAnssiAdGroupMemberTable -Row $groups

    Returns @{ 'CN=Domain Admins,...' = @('CN=alice,...') }.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Row
    )

    $member = @{}
    foreach ($item in $Row) {
        $values = [System.Collections.Generic.List[string]]::new()
        foreach ($value in $item.Attribute['member']) {
            if ($value) { $values.Add([string]$value) }
        }
        $member[[string]$item.DistinguishedName] = $values.ToArray()
    }
    return $member
}
