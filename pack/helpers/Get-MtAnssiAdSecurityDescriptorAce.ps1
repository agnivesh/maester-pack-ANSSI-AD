function Get-MtAnssiAdSecurityDescriptorAce {
    <#
    .SYNOPSIS
    Returns the entries of the DACL of a binary security descriptor.

    .DESCRIPTION
    Walks the discretionary access control list (DACL) of a self-relative security descriptor,
    as stored in Active Directory, and returns one object per entry, in order: its position,
    Type (Allow, Deny, ConditionalDeny or Other), raw AceType, access Mask, ObjectType and
    InheritedObjectType (GUID text, empty when absent), the Inherits (by every level
    below), InheritOnly and IsInherited flags,
    Conditional, and the trustee Sid.

    Allow and Deny cover the basic and object entry types (0, 1, 5, 6). The callback entry
    types, whose grant depends on a condition that is not evaluated here, are read with their
    Sid and Conditional set: the allow types (9, 11) as Allow, so that a grant that may apply is
    reported; the deny types (10, 12) as ConditionalDeny, which never cancels a grant. A compound
    allow entry (4) throws, because its grant cannot be read. Any other type is returned as
    Other with no Sid.

    A NULL DACL, which the descriptor marks as present but without an ACL, allows every account
    full control: it is returned as one Allow entry for Everyone (S-1-1-0) with GenericAll. An
    empty DACL, an ACL with no entries, allows nobody and gives nothing. Throws when the
    descriptor does not hold a DACL at all (the DACL-present flag is clear): that is what a
    descriptor read without the DACL, or without the right to read it, looks like, and it must
    not be taken for a NULL DACL.

    The bytes are read directly, so this works on every platform, unlike the .NET access control
    classes, which are not supported outside Windows. Throws when the descriptor is malformed:
    its header must be valid (Get-MtAnssiAdDescriptorControl), the DACL must lie inside
    the descriptor with the size its header announces, and every entry inside the DACL.

    .PARAMETER Descriptor
    The bytes of the security descriptor.

    .EXAMPLE
    Get-MtAnssiAdSecurityDescriptorAce -Descriptor $bytes

    Returns the entries of the DACL.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [byte[]] $Descriptor
    )

    $control = Get-MtAnssiAdDescriptorControl -Descriptor $Descriptor
    if (($control -band 0x0004) -eq 0) {
        throw ('The security descriptor holds no DACL: the access it grants cannot be told from ' +
            'a descriptor that was read without it.')
    }
    $daclOffset = [BitConverter]::ToUInt32($Descriptor, 16)
    $entries = [System.Collections.Generic.List[object]]::new()
    if ($daclOffset -eq 0) {
        $entries.Add([PSCustomObject]@{
                Index               = 0
                Type                = 'Allow'
                AceType             = 0
                Mask                = [uint32]0x10000000
                ObjectType          = ''
                InheritedObjectType = ''
                Inherits            = $false
                InheritOnly         = $false
                IsInherited         = $false
                Conditional         = $false
                Sid                 = 'S-1-1-0'
            })
        return $entries.ToArray()
    }
    $daclEnd = Get-MtAnssiAdDaclEnd -Descriptor $Descriptor -Offset $daclOffset

    $aceCount = [BitConverter]::ToUInt16($Descriptor, $daclOffset + 4)
    $position = $daclOffset + 8
    for ($index = 0; $index -lt $aceCount; $index++) {
        if ($position + 8 -gt $daclEnd) {
            throw "Entry $index of the DACL does not fit in the DACL."
        }
        $size = [int][BitConverter]::ToUInt16($Descriptor, $position + 2)
        if ($size -lt 8 -or $position + $size -gt $daclEnd) {
            throw "Entry $index of the DACL has a size of $size that does not fit."
        }
        $entry = ConvertFrom-MtAnssiAdBinaryAce -Bytes $Descriptor -Offset $position -Index $index
        $entries.Add($entry)
        $position += $size
    }

    return $entries.ToArray()
}
