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
