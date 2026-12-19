function Get-MtAnssiAdAceReadMask {
    <#
    .SYNOPSIS
    Returns the rights to read of one DACL entry, for the object and for the objects below it.

    .DESCRIPTION
    Keeps read attributes (0x10), list contents (0x4), list object (0x80) and extended rights
    (0x100) of the mask, after generic all, read and execute are replaced by the rights of a
    directory object that they stand for. An inherit-only entry that does not reach every level
    still gives its rights on the direct children, so it counts as Below.

    .PARAMETER Ace
    An entry that Get-MtAnssiAdSecurityDescriptorAce returned.

    .EXAMPLE
    Get-MtAnssiAdAceReadMask -Ace $entry

    Returns an object with Here and Below, each 0 when the entry gives no such right there.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $Ace
    )

    $mask = [int64]$Ace.Mask
    foreach ($pair in @(@(0x10000000L, 0x194L), @(0x80000000L, 0x94L), @(0x20000000L, 0x4L))) {
        if ($mask -band $pair[0]) { $mask = $mask -bor $pair[1] }
    }
    $read = $mask -band 0x194L
    return [pscustomobject]@{
        Here  = if ($Ace.InheritOnly) { 0L } else { $read }
        Below = if ($Ace.Inherits -or $Ace.InheritOnly) { $read } else { 0L }
    }
}
