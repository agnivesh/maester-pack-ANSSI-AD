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
