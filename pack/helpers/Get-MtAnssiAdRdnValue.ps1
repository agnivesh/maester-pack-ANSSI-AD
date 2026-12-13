function Get-MtAnssiAdRdnValue {
    <#
    .SYNOPSIS
    Returns the name of an object from its distinguished name.

    .DESCRIPTION
    Takes the value of the first component and removes the escapes of RFC 4514: a backslash
    before a character, or before the two hexadecimal digits of a byte. Consecutive bytes are
    decoded together as UTF-8, since one character can take several; a byte that is not valid
    UTF-8 becomes U+FFFD. Use it when the name
    attribute was not returned: the directory always returns the distinguished name.

    .PARAMETER DistinguishedName
    The distinguished name of the object.

    .EXAMPLE
    Get-MtAnssiAdRdnValue -DistinguishedName 'CN=Doe\, John,OU=Staff,DC=x'

    Returns 'Doe, John'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $DistinguishedName
    )

    $first = [regex]::Split($DistinguishedName, '(?<=(?:^|[^\\])(?:\\\\)*),')[0]
    return ($first -replace '^[^=]*=', '') -replace '((?:\\[0-9a-f]{2})+)|\\(.)', {
        if (-not $_.Groups[1].Success) { return $_.Groups[2].Value }
        $bytes = [Convert]::FromHexString($_.Groups[1].Value.Replace('\', ''))
        [System.Text.Encoding]::UTF8.GetString($bytes)
    }
}
