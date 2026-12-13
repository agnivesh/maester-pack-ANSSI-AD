function ConvertFrom-MtAnssiAdBinaryAce {
    <#
    .SYNOPSIS
    Reads one access control entry from the bytes of a security descriptor.

    .DESCRIPTION
    Reads the entry that starts at the given offset: its type, flags, access mask and, for object
    entries (types 5, 6, 11 and 12), the object type and inherited object type GUIDs that the
    object flags announce, then the trustee SID. Inherits is true for an entry that every level
    below inherits (CONTAINER_INHERIT without NO_PROPAGATE_INHERIT). Types 0 and 5 are Allow, 1
    and 6 are Deny. The callback types carry a condition that is not evaluated: 9 and 11 are read
    as Allow and 10 and 12 as ConditionalDeny, all with Conditional set. A compound allow entry
    (4) throws, because its grant cannot be read. Any other type is returned as Other with no Sid.
    The caller checks that the entry size fits in the bytes. Throws when the SID, its
    sub-authorities included, does not fit in the entry.

    .PARAMETER Bytes
    The bytes of the security descriptor.

    .PARAMETER Offset
    The position of the entry in the bytes.

    .PARAMETER Index
    The position of the entry in the DACL, returned as Index.

    .EXAMPLE
    ConvertFrom-MtAnssiAdBinaryAce -Bytes $descriptor -Offset 48 -Index 0

    Returns the first entry of a DACL that starts at position 40.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [byte[]] $Bytes,

        [Parameter(Mandatory)]
        [int] $Offset,

        [Parameter(Mandatory)]
        [int] $Index
    )

    $aceType = $Bytes[$Offset]
    $aceFlags = $Bytes[$Offset + 1]
    $size = [int][BitConverter]::ToUInt16($Bytes, $Offset + 2)
    if ($aceType -eq 4) {
        throw "Entry $Index is a compound allow entry: its grant cannot be read."
    }
    $type = @{
        0 = 'Allow'; 5 = 'Allow'; 9 = 'Allow'; 11 = 'Allow'
        1 = 'Deny'; 6 = 'Deny'; 10 = 'ConditionalDeny'; 12 = 'ConditionalDeny'
    }[[int]$aceType]
    if ($null -eq $type) { $type = 'Other' }
    $conditional = $aceType -in 9, 10, 11, 12

    $objectType = ''
    $inheritedObjectType = ''
    $sidOffset = $Offset + 8
    if ($aceType -in 5, 6, 11, 12) {
        $objectFlags = [BitConverter]::ToUInt32($Bytes, $Offset + 8)
        $sidOffset = $Offset + 12
        if ($objectFlags -band 1) {
            $guidBytes = [byte[]]$Bytes[$sidOffset..($sidOffset + 15)]
            $objectType = [guid]::new($guidBytes).ToString()
            $sidOffset += 16
        }
        if ($objectFlags -band 2) {
            $guidBytes = [byte[]]$Bytes[$sidOffset..($sidOffset + 15)]
            $inheritedObjectType = [guid]::new($guidBytes).ToString()
            $sidOffset += 16
        }
    }

    $sid = $null
    if ($type -ne 'Other') {
        # An index past the bytes reads as 0 here; the SID header then does not fit anyway.
        $sidEnd = $sidOffset + 8 + 4 * [int]$Bytes[$sidOffset + 1]
        if ($sidEnd -gt $Offset + $size) {
            throw "The SID of entry $Index does not fit in the entry."
        }
        $sid = Get-MtAnssiAdSidAt -Bytes $Bytes -Offset $sidOffset
    }

    [PSCustomObject]@{
        Index               = $Index
        Type                = $type
        AceType             = [int]$aceType
        Mask                = [BitConverter]::ToUInt32($Bytes, $Offset + 4)
        ObjectType          = $objectType
        InheritedObjectType = $inheritedObjectType
        Inherits            = ($aceFlags -band 0x06) -eq 0x02
        InheritOnly         = [bool]($aceFlags -band 0x08)
        IsInherited         = [bool]($aceFlags -band 0x10)
        Conditional         = $conditional
        Sid                 = $sid
    }
}
