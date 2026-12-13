function Get-MtAnssiAdDaclEnd {
    <#
    .SYNOPSIS
    Returns the position just after the DACL of a security descriptor, after checking it fits.

    .DESCRIPTION
    An ACL header (MS-DTYP 2.4.5) holds the revision, a reserved byte, the ACL size in bytes (2
    bytes, little-endian), the number of entries and a reserved word. Throws when the header or
    the size it announces does not fit in the descriptor, or the size is smaller than the header,
    so a caller never reads entries outside the DACL; and when the position is inside the 20-byte
    header of the descriptor, whose bytes could pass as an empty DACL. Throws too when the
    revision is neither 2 nor 4 (used for object entries), the two that MS-DTYP defines.

    .PARAMETER Descriptor
    The self-relative security descriptor.

    .PARAMETER Offset
    The position of the DACL, from the descriptor header.

    .EXAMPLE
    Get-MtAnssiAdDaclEnd -Descriptor $descriptor -Offset $daclOffset

    Returns the offset of the first byte after the DACL.
    #>
    [CmdletBinding()]
    [OutputType([long])]
    param(
        [Parameter(Mandatory)]
        [byte[]] $Descriptor,

        [Parameter(Mandatory)]
        [long] $Offset
    )

    if ($Offset -lt 20) {
        throw "The DACL at position $Offset lies inside the header of the security descriptor."
    }
    if ($Offset + 8 -gt $Descriptor.Length) {
        throw "The DACL at position $Offset does not fit in the security descriptor."
    }
    if ($Descriptor[$Offset] -notin 2, 4) {
        throw "The DACL has revision $($Descriptor[$Offset]), not 2 or 4."
    }
    $size = [BitConverter]::ToUInt16($Descriptor, $Offset + 2)
    if ($size -lt 8 -or $Offset + $size -gt $Descriptor.Length) {
        throw ("The DACL at position $Offset has a size of $size that does not fit in the " +
            'security descriptor.')
    }

    return $Offset + $size
}
