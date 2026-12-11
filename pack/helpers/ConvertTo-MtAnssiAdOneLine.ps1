function ConvertTo-MtAnssiAdOneLine {
    <#
    .SYNOPSIS
    Puts a text, such as an error message, on one line of limited length.

    .DESCRIPTION
    Replaces every run of white space, line breaks included, with one space, trims the ends and
    cuts the text at MaxLength characters, followed by '...' when it was longer. The result is
    not escaped for markdown.

    .PARAMETER Text
    The text.

    .PARAMETER MaxLength
    The most characters kept.

    .EXAMPLE
    ConvertTo-MtAnssiAdOneLine -Text $_.Exception.Message -MaxLength 200

    Returns the message on one line.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $Text,

        [Parameter(Mandatory)]
        [int] $MaxLength
    )

    $line = ($Text -replace '\s+', ' ').Trim()
    if ($line.Length -gt $MaxLength) { $line = $line.Substring(0, $MaxLength) + '...' }
    return $line
}
