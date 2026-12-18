function ConvertTo-MtAnssiAdUnreadTemplate {
    <#
    .SYNOPSIS
    Lists the selected templates that could not be assessed, each with the reason.

    .DESCRIPTION
    A template is not assessed when its owner, permissions or class were not read (Problem), or
    when what decides whether it is of the kind was not returned (Unread, for example the name
    flags). Returns DistinguishedName, Name and Problem for each.

    .PARAMETER Template
    The selected templates, as the Select-MtAnssiAd...Template functions return them.

    .EXAMPLE
    ConvertTo-MtAnssiAdUnreadTemplate -Template $selected

    Returns the templates to count as not assessed.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Template
    )

    foreach ($item in $Template) {
        if (-not ($item.Problem -or $item.Unread)) { continue }
        $default = 'The name flags were not returned.'
        $problem = @($item.Problem, $default).Where({ $_ }, 'First')
        [PSCustomObject]@{
            DistinguishedName = $item.DistinguishedName; Name = $item.Name
            Problem           = $problem[0]
        }
    }
}
