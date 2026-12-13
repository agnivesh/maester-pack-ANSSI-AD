function ConvertFrom-MtAnssiAdSidValue {
    <#
    .SYNOPSIS
    Returns the text of a SID value from Maester's collected data, whatever form it has.

    .DESCRIPTION
    Maester returns a SID as a SecurityIdentifier on Windows, as an object with a Value property
    elsewhere, and as the raw bytes when it could not decode them (ConvertFrom-MtAnssiAdSidByte
    reads those). Text is returned as it is. Returns $null for no value, bytes that are not a
    SID, or an empty Value.

    .PARAMETER Value
    The SID value, for example the Sid property of a collected trust.

    .EXAMPLE
    ConvertFrom-MtAnssiAdSidValue -Value $trust.Sid

    Returns, for example, S-1-5-21-1-2-3.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [object] $Value
    )

    if ($Value -is [byte[]]) { return ConvertFrom-MtAnssiAdSidByte -Byte $Value }
    if ($null -ne $Value -and $null -ne $Value.PSObject.Properties['Value']) {
        $Value = $Value.Value
    }
    $text = [string]$Value
    if ($text) { return $text }
    return $null
}
