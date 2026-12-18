function ConvertFrom-MtAnssiAdKeyCredential {
    <#
    .SYNOPSIS
    Reads one value of msDS-KeyCredentialLink.

    .DESCRIPTION
    A value is a DN-Binary string, B:<length of the hex>:<hex>:<DN of the object>, and the bytes
    are a KEYCREDENTIALLINK_BLOB (MS-ADTS 2.2.20): a 4-byte version, which must be 0x200, then
    entries of a 2-byte length, a 1-byte identifier and the value. Returns Valid, Reason (why it
    is not valid), Usage (1 NGC, 7 FIDO, 8 FEK; the number as read), Source (0 is AD; the number
    as read), DeviceId (the GUID as text, or empty for all zeros or when absent), Created and
    LastLogon (UTC, or $null when absent). A value that does not follow the specification is not
    valid: the pack does not guess at it.

    .PARAMETER Value
    The text of one value of msDS-KeyCredentialLink.

    .EXAMPLE
    ConvertFrom-MtAnssiAdKeyCredential -Value $row.Attribute['msDS-KeyCredentialLink'][0]
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyString()]
        [string] $Value
    )

    $result = [pscustomobject]@{
        Valid = $false; Reason = ''; Usage = $null; Source = $null
        DeviceId = ''; Created = $null; LastLogon = $null
    }
    if ($Value -notmatch '^B:(\d+):([0-9A-Fa-f]*):') {
        $result.Reason = 'it is not a DN-Binary value'
        return $result
    }
    $stated = 0
    if (-not [int]::TryParse($Matches[1], [ref]$stated)) {
        $result.Reason = 'the length it states is beyond the integer range'
        return $result
    }
    $decoded = ConvertFrom-MtAnssiAdKeyCredentialHex -Hex $Matches[2] -Length $stated
    if ($null -eq $decoded.Bytes) {
        $result.Reason = $decoded.Reason
        return $result
    }
    $bytes = $decoded.Bytes
    if ([BitConverter]::ToUInt32($bytes, 0) -ne 0x200) {
        $result.Reason = 'its version is not 0x200'
        return $result
    }
    $entry = Read-MtAnssiAdKeyCredentialEntry -Bytes $bytes
    if (-not $entry.Valid) {
        $result.Reason = $entry.Reason
        return $result
    }
    $missing = Get-MtAnssiAdKeyCredentialMissing -Field $entry.Field
    if ($missing) {
        $result.Reason = "it has no $missing entry, which every key must hold"
        return $result
    }
    $field = Get-MtAnssiAdKeyCredentialField -Field $entry.Field
    $result.Valid = $true
    $result.Usage = $field.Usage
    $result.Source = $field.Source
    $result.DeviceId = $field.DeviceId
    $result.Created = $field.Created
    $result.LastLogon = $field.LastLogon
    return $result
}
