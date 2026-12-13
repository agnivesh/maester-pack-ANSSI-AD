function Format-MtAnssiAdUnreadObjectNote {
    <#
    .SYNOPSIS
    Says how many objects could not be assessed, in whole or in part, and why.

    .DESCRIPTION
    Counts the objects with a Problem (Search-MtAnssiAdObjectSecurity) and names up to three of
    them with it, escaped for markdown. An object that has both a Problem and its entries was
    judged as far as possible and is counted too. Returns an empty string when there is none.

    .PARAMETER Object
    The objects, with DistinguishedName and Problem.

    .PARAMETER Scope
    What the objects are, in the plural, such as 'schema objects'.

    .EXAMPLE
    Format-MtAnssiAdUnreadObjectNote -Object $objects -Scope 'schema objects'

    Returns '1 of 2 schema objects could not be assessed, or only in part: ...'
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [object[]] $Object,

        [Parameter(Mandatory)]
        [string] $Scope
    )

    $unread = @($Object | Where-Object { $_.Problem })
    if ($unread.Count -eq 0) { return '' }
    $shown = foreach ($item in ($unread | Select-Object -First 3)) {
        $dn = Get-MtAnssiAdDnRelative -DistinguishedName $item.DistinguishedName
        $problem = ([string]$item.Problem).TrimEnd('.')
        "$(Get-MtSafeMarkdown $dn) ($(Get-MtSafeMarkdown $problem))"
    }
    $more = if ($unread.Count -gt 3) { ', and others' } else { '' }
    return "$($unread.Count) of $($Object.Count) $Scope could not be assessed, or only in part: " +
    "$($shown -join '; ')$more."
}
