function Get-MtAnssiAdUnknownPublicationRow {
    <#
    .SYNOPSIS
    Names the templates that were left out as unpublished although a CA did not return its list.

    .DESCRIPTION
    A template counts as unpublished when no list of templates names it. When a CA returned no
    list, a template may be published after all. The templates that were left out only for that
    reason are a finding that ordinary accounts could use, or an unread template: the result
    must stay open for them. Returns one row (DistinguishedName, Name, Problem) for each of up to
    ten such templates, each name once, and a last row that counts the others. A template that
    needs an approval is no finding and is not named.

    .PARAMETER Row
    The rows of Get-MtAnssiAdEnrollmentFinding, with Published and ApprovalRequired.

    .PARAMETER NotPublished
    The unread templates that no list publishes (NotPublished of Split-MtAnssiAdUnreadTemplate).

    .EXAMPLE
    Get-MtAnssiAdUnknownPublicationRow -Row $row -NotPublished $split.NotPublished

    Returns the rows to count as not assessed.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Row,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $NotPublished
    )

    $left = @(@($Row | Where-Object { -not $_.Published -and -not $_.ApprovalRequired }) +
        $NotPublished | Group-Object -Property Name | ForEach-Object { $_.Group[0] })
    $problem = 'No list of a CA names it, but a CA returned no list of templates, so it ' +
    'may be published.'
    foreach ($item in @($left | Select-Object -First 10)) {
        [PSCustomObject]@{
            DistinguishedName = $item.DistinguishedName; Name = $item.Name; Problem = $problem }
    }
    if ($left.Count -gt 10) {
        [PSCustomObject]@{
            DistinguishedName = 'more templates'; Name = 'more templates'
            Problem           = "$($left.Count - 10) more, with the same reason."
        }
    }
}
