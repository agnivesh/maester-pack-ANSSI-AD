function ConvertTo-MtAnssiAdLdapFilterValue {
    <#
    .SYNOPSIS
    Escapes a value to compare in an LDAP search filter.

    .DESCRIPTION
    A filter gives special meaning to the backslash, the asterisk, the parentheses and the NUL
    character (RFC 4515, section 3). Each one is written as a backslash and its two hex digits,
    so a value read from the directory, such as a distinguished name with a comma escaped as \,
    or a name in parentheses, is compared as it is and cannot change the filter around it.

    .PARAMETER Value
    The value to compare, for example a distinguished name.

    .EXAMPLE
    "(memberOf=$(ConvertTo-MtAnssiAdLdapFilterValue -Value 'CN=Ops (EU),DC=contoso,DC=com'))"

    Returns (memberOf=CN=Ops \28EU\29,DC=contoso,DC=com).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $Value
    )

    $escaped = [System.Text.StringBuilder]::new()
    foreach ($character in $Value.ToCharArray()) {
        if ($character -in [char]'\', [char]'*', [char]'(', [char]')', [char]0) {
            [void]$escaped.AppendFormat('\{0:x2}', [int]$character)
        } else {
            [void]$escaped.Append($character)
        }
    }
    return $escaped.ToString()
}
