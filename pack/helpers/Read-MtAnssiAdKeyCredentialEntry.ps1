function Read-MtAnssiAdKeyCredentialEntry {
    <#
    .SYNOPSIS
    Splits the entries of a KEYCREDENTIALLINK_BLOB after its version.

    .DESCRIPTION
    Walks the entries of MS-ADTS 2.2.20.3 (length 2 bytes, identifier 1 byte, value) from byte 4.
    Returns Valid, Reason and Field, a hashtable from the identifier to the bytes of its value.
    The blob is not valid when an identifier repeats (MS-ADTS 2.2.20.2 sorts the entries by
    identifier, and each identifier describes one aspect, so a repeat is a value that does not
    follow the specification, and a later entry must not replace an earlier one), when an entry
    runs past the end of the bytes, or when KeyID (0x01),
    KeyHash (0x02), KeyUsage (0x04), KeySource (0x05), DeviceId (0x06),
    KeyApproximateLastLogonTimeStamp (0x08) or KeyCreationTime (0x09) does not have the length
    that MS-ADTS 2.2.20.6 gives (32, 32, 1, 1, 16, 8 and 8 bytes).

    .PARAMETER Bytes
    The bytes of the blob, version included.

    .EXAMPLE
    Read-MtAnssiAdKeyCredentialEntry -Bytes $bytes
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [byte[]] $Bytes
    )

    $result = [pscustomobject]@{ Valid = $false; Reason = ''; Field = @{} }
    $length = @{ 1 = 32; 2 = 32; 4 = 1; 5 = 1; 6 = 16; 8 = 8; 9 = 8 }
    $position = 4
    while ($position -lt $Bytes.Length) {
        if ($position + 3 -gt $Bytes.Length) {
            $result.Reason = 'an entry is cut short'
            return $result
        }
        $size = [int][BitConverter]::ToUInt16($Bytes, $position)
        $id = [int]$Bytes[$position + 2]
        $position += 3
        $wrong = $length.ContainsKey($id) -and $length[$id] -ne $size
        if ($position + $size -gt $Bytes.Length -or $wrong) {
            $result.Reason = "the entry $id has a length that the specification does not give"
            return $result
        }
        if ($result.Field.ContainsKey($id)) {
            $result.Reason = "the identifier $id repeats, and an entry cannot replace another"
            return $result
        }
        $result.Field[$id] = [byte[]]::new($size)
        if ($size -gt 0) {
            [Array]::Copy($Bytes, $position, $result.Field[$id], 0, $size)
        }
        $position += $size
    }
    $result.Valid = $true
    return $result
}
