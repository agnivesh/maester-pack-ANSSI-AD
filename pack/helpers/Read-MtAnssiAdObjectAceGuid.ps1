function Read-MtAnssiAdObjectAceGuid {
    <#
    .SYNOPSIS
    Reads the object type and inherited object type GUIDs from an object ACE.

    .DESCRIPTION
    Checks that the object flags and each announced 16-byte GUID fit within the entry bounds before
    reading them. Returns ObjectType, InheritedObjectType and the SidOffset that follows.

    .PARAMETER Bytes
    The bytes of the security descriptor.

    .PARAMETER Offset
    The start offset of the ACE in Bytes.

    .PARAMETER End
    The exclusive end offset of the ACE in Bytes (Offset + Size).

    .PARAMETER Index
    The index of the ACE in the DACL, used in error messages.

    .EXAMPLE
    Read-MtAnssiAdObjectAceGuid -Bytes $bytes -Offset 48 -End 84 -Index 0

    Reads the object flags and GUIDs of entry 0 and returns the following SID offset.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [byte[]] $Bytes,

        [Parameter(Mandatory)]
        [int] $Offset,

        [Parameter(Mandatory)]
        [int] $End,

        [Parameter(Mandatory)]
        [int] $Index
    )

    if ($Offset + 12 -gt $End) {
        throw "Entry $Index is too short for object flags."
    }
    $objectFlags = [BitConverter]::ToUInt32($Bytes, $Offset + 8)
    $sidOffset = $Offset + 12
    $objectType = ''
    $inheritedObjectType = ''

    if ($objectFlags -band 1) {
        if ($sidOffset + 16 -gt $End) {
            throw "Entry $Index is too short for an object GUID."
        }
        $guidBytes = [byte[]]$Bytes[$sidOffset..($sidOffset + 15)]
        $objectType = [guid]::new($guidBytes).ToString()
        $sidOffset += 16
    }
    if ($objectFlags -band 2) {
        if ($sidOffset + 16 -gt $End) {
            throw "Entry $Index is too short for an object GUID."
        }
        $guidBytes = [byte[]]$Bytes[$sidOffset..($sidOffset + 15)]
        $inheritedObjectType = [guid]::new($guidBytes).ToString()
        $sidOffset += 16
    }

    [PSCustomObject]@{
        ObjectType          = $objectType
        InheritedObjectType = $inheritedObjectType
        SidOffset           = $sidOffset
    }
}
