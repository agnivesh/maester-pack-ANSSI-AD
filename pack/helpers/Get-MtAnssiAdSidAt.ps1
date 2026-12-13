function Get-MtAnssiAdSidAt {
    <#
    .SYNOPSIS
    Reads the binary SID that starts at a position in a security descriptor or an entry.

    .DESCRIPTION
    A binary SID (MS-DTYP 2.4.2.2) holds the revision, the number of sub-authorities, the
    6-byte identifier authority and 4 bytes per sub-authority. Takes those bytes from the
    position given and decodes them with ConvertFrom-MtAnssiAdSidByte, which works on every
    platform. Bytes after the SID are not read.

    Throws when the SID does not fit in the bytes, or when the bytes are not a SID (another
    revision, more than 15 sub-authorities): a caller never takes a wrong owner or trustee.

    .PARAMETER Bytes
    The bytes that hold the SID, such as a whole security descriptor.

    .PARAMETER Offset
    The position of the first byte of the SID.

    .EXAMPLE
    Get-MtAnssiAdSidAt -Bytes $descriptor -Offset $ownerOffset

    Returns, for example, S-1-5-21-1-2-3-512.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [byte[]] $Bytes,

        [Parameter(Mandatory)]
        [long] $Offset
    )

    $tooShort = "The SID at position $Offset does not fit in $($Bytes.Length) bytes."
    if ($Offset -lt 0 -or $Offset + 8 -gt $Bytes.Length) { throw $tooShort }
    $end = $Offset + 8 + 4 * [long]$Bytes[$Offset + 1]
    if ($end -gt $Bytes.Length) { throw $tooShort }

    $sid = ConvertFrom-MtAnssiAdSidByte -Byte ([byte[]]$Bytes[$Offset..($end - 1)])
    if (-not $sid) { throw "The bytes at position $Offset are not a SID." }
    return $sid
}
