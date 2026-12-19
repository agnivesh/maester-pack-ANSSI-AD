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
    # Generic all, read and execute, with the rights of directory objects that they stand for.
    $generic = @(@(0x10000000L, 0x194L), @(0x80000000L, 0x94L), @(0x20000000L, 0x4L))
    $denied = @{ Here = 0L; Below = 0L }
    foreach ($entry in @($Ace | Where-Object { $_.Sid -eq 'S-1-5-7' })) {
        $mask = [int64]$entry.Mask
        foreach ($pair in $generic) { if ($mask -band $pair[0]) { $mask = $mask -bor $pair[1] } }
        $here = if ($entry.InheritOnly) { 0L } else { $mask }
        $below = if ($entry.Inherits) { $mask } else { 0L }
        if ($entry.Type -eq 'Deny' -and -not $entry.ObjectType) {
            $denied.Here = $denied.Here -bor $here
            if (-not $entry.InheritedObjectType) { $denied.Below = $denied.Below -bor $below }
        }
        if ($entry.Type -ne 'Allow') { continue }
        $here = $here -band (-bnot $denied.Here) -band 0x194L
        $below = $below -band (-bnot $denied.Below) -band 0x194L
        if (($here -bor $below) -eq 0) { continue }
        [pscustomobject]@{
            Right       = @($right.Keys | Where-Object {
                    ($here -bor $below) -band $right[$_] }) -join ', '
            AppliesTo   = @(if ($here) { 'This object' }; if ($below) { 'Objects below' }) -join ', '
            IsInherited = $entry.IsInherited
        }
    }
}
