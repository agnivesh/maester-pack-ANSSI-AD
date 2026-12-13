function Get-MtAnssiAdRdnValue {
    <#
    .SYNOPSIS
    Returns the name of an object from its distinguished name.

    .DESCRIPTION
    Takes the value of the first component and removes the escapes of RFC 4514: a backslash
    before a character, or before the two hexadecimal digits of one. Use it when the name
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
    return ($first -replace '^[^=]*=', '') -replace '\\([0-9a-f]{2}|.)', {
        $escaped = $_.Groups[1].Value
        if ($escaped.Length -eq 2) { [char][Convert]::ToInt32($escaped, 16) } else { $escaped }
    }
}
