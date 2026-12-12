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
