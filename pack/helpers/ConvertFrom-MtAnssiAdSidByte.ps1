function ConvertFrom-MtAnssiAdSidByte {
    <#
    .SYNOPSIS
    Converts the binary form of a SID, as the directory stores objectSid, to its string form.

    .DESCRIPTION
    A binary SID (MS-DTYP 2.4.2.2) holds the revision (1), the number of sub-authorities (at most
    15), the identifier authority (6 bytes, most significant first) and the sub-authorities
    (4 bytes each, least significant first). The pack decodes it itself because the .NET class
    SecurityIdentifier throws on every platform but Windows.

    Returns $null when the bytes are not such a SID: no bytes, another revision, more than 15
    sub-authorities, or a length that does not match the number of sub-authorities.

    .PARAMETER Byte
    The binary SID.

    .EXAMPLE
    ConvertFrom-MtAnssiAdSidByte -Byte $row.Attribute['objectSid'][0]

    Returns, for example, S-1-5-32-554.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [byte[]] $Byte
    )

    if ($null -eq $Byte -or $Byte.Length -lt 8 -or $Byte[0] -ne 1) { return $null }
    $count = [int]$Byte[1]
    if ($count -gt 15 -or $Byte.Length -ne 8 + 4 * $count) { return $null }

    $authority = [uint64]0
    foreach ($index in 2..7) { $authority = $authority * 256 + $Byte[$index] }
    $parts = [System.Collections.Generic.List[string]]::new()
    $parts.Add("S-1-$authority")
    for ($index = 0; $index -lt $count; $index++) {
        $parts.Add([string][BitConverter]::ToUInt32($Byte, 8 + 4 * $index))
    }
    return $parts -join '-'
}
