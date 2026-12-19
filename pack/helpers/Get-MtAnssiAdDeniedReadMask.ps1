function Get-MtAnssiAdDeniedReadMask {
    <#
    .SYNOPSIS
    Returns the rights to read that earlier deny entries take away from an allow entry.

    .DESCRIPTION
    A deny entry counts when it is for everything or for the same attribute, property set or
    extended right as the allow entry. For the objects below it must also reach as deep as the
    allow entry, and be for every class or for the same one. A deny of a property set is not
    applied to one attribute of the set, so the right is then reported although it is denied.

    .PARAMETER Ace
    The allow entry.

    .PARAMETER Deny
    The deny entries before it, for the same trustee.

    .EXAMPLE
    Get-MtAnssiAdDeniedReadMask -Ace $entry -Deny $deny

    Returns an object with Here and Below.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $Ace,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Deny
    )

    $here = 0L
    $below = 0L
    foreach ($entry in $Deny) {
        if ($entry.ObjectType -and $entry.ObjectType -ne $Ace.ObjectType) { continue }
        $mask = Get-MtAnssiAdAceReadMask -Ace $entry
        $here = $here -bor $mask.Here
        $isDeep = $entry.Inherits -or -not $Ace.Inherits
        if ($isDeep -and $entry.InheritedObjectType -in '', $Ace.InheritedObjectType) {
            $below = $below -bor $mask.Below
        }
    }
    return [pscustomobject]@{ Here = $here; Below = $below }
}
