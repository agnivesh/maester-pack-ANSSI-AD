function ConvertFrom-MtAnssiAdKeyCredentialHex {
    <#
    .SYNOPSIS
    Turns the hex part of a DN-Binary value into bytes, or says why it cannot.

    .DESCRIPTION
    The part must have the length that the value states, an even number of hex digits, and room
    for at least the 4-byte version. Returns Bytes ($null when not usable) and Reason, one
    sentence per cause: an odd number of digits, fewer digits than a version needs, a stated
    length that differs from the digits.

    .PARAMETER Hex
    The hex digits of the value.

    .PARAMETER Length
    The length that the value states for the hex digits.

    .EXAMPLE
    ConvertFrom-MtAnssiAdKeyCredentialHex -Hex '00020000' -Length 8
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Hex,
        [Parameter(Mandatory)] [int] $Length
    )

    $result = [pscustomobject]@{ Bytes = $null; Reason = '' }
    if ($Hex.Length % 2 -ne 0) {
        $result.Reason = 'its hex part has an odd number of digits'
    } elseif ($Hex.Length -lt 8) {
        $result.Reason = 'its hex part is shorter than the version (4 bytes)'
    } elseif ($Length -ne $Hex.Length) {
        $result.Reason = 'the length it states does not match its hex part'
    } else {
        $bytes = [byte[]]::new($Hex.Length / 2)
        for ($i = 0; $i -lt $bytes.Length; $i++) {
            $bytes[$i] = [Convert]::ToByte($Hex.Substring(2 * $i, 2), 16)
        }
        $result.Bytes = $bytes
    }
    return $result
}
