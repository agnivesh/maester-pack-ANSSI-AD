function Get-MtAnssiAdAnonymousReadRight {
    <#
    .SYNOPSIS
    Lists the rights to read that the DACL of an object grants to Anonymous Logon.

    .DESCRIPTION
    Goes through the entries in order and returns one row per allow entry of S-1-5-7 that grants
    one of these rights: read attributes (0x10), list contents (0x4), list object (0x80) or
    extended rights (0x100), or a generic right that holds one of them. The right to read only
    the permissions is left out. What an earlier deny entry of S-1-5-7 takes away is left out,
    when the deny is for every attribute. Each row has Right, AppliesTo (the object, the objects
    below, or both) and IsInherited.

    .PARAMETER Ace
    The entries of the DACL, as Get-MtAnssiAdSecurityDescriptorAce returns them.

    .EXAMPLE
    Get-MtAnssiAdAnonymousReadRight -Ace $object.Ace

    Returns nothing when Anonymous Logon may read nothing.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Ace
    )

    $right = [ordered]@{
        'Read attributes' = 0x10; 'List contents' = 0x4; 'List object' = 0x80
        'Extended rights' = 0x100
    }
    $place = '', 'This object', 'Objects below', 'This object, Objects below'
    $deniedHere = 0L
    $deniedBelow = 0L
    foreach ($entry in @($Ace | Where-Object { $_.Sid -eq 'S-1-5-7' })) {
        $mask = Get-MtAnssiAdAceReadMask -Ace $entry
        if ($entry.Type -eq 'Deny' -and -not $entry.ObjectType) {
            $deniedHere = $deniedHere -bor $mask.Here
            if (-not $entry.InheritedObjectType) { $deniedBelow = $deniedBelow -bor $mask.Below }
        }
        if ($entry.Type -ne 'Allow') { continue }
        $here = $mask.Here -band (-bnot $deniedHere)
        $below = $mask.Below -band (-bnot $deniedBelow)
        $both = $here -bor $below
        if ($both -eq 0) { continue }
        [pscustomobject]@{
            Right       = @($right.Keys | Where-Object { $both -band $right[$_] }) -join ', '
            AppliesTo   = $place[[int]($here -ne 0) + 2 * [int]($below -ne 0)]
            IsInherited = $entry.IsInherited
        }
    }
}
