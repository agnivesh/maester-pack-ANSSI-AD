function ConvertFrom-MtAnssiAdKeyCredentialHex {
    <#
    .SYNOPSIS
    Turns the hex part of a DN-Binary value into bytes, or nothing when it is not usable.

    .DESCRIPTION
    The part must have the length that the value states, an even number of hex digits, and room
    for at least the 4-byte version.

    .PARAMETER Hex
    The hex digits of the value.

    .PARAMETER Length
    The length that the value states for the hex digits.

    .EXAMPLE
    ConvertFrom-MtAnssiAdKeyCredentialHex -Hex '00020000' -Length 8
    #>
    [CmdletBinding()]
    [OutputType([byte[]])]
    param(
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Hex,
        [Parameter(Mandatory)] [int] $Length
    )

    if ($Length -ne $Hex.Length -or $Hex.Length % 2 -ne 0 -or $Hex.Length -lt 8) {
        return $null
    }
    $bytes = [byte[]]::new($Hex.Length / 2)
    for ($i = 0; $i -lt $bytes.Length; $i++) {
        $bytes[$i] = [Convert]::ToByte($Hex.Substring(2 * $i, 2), 16)
    }
    return $bytes
}
