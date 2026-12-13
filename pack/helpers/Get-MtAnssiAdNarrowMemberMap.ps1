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
