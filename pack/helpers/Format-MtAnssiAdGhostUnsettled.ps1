function Format-MtAnssiAdGhostUnsettled {
    <#
    .SYNOPSIS
    Writes the sentence that counts the delegation targets whose absence proves nothing.

    .DESCRIPTION
    Counts the targets that no account of the domain holds and that could not be called
    unregistered (Get-MtAnssiAdDelegationTargetStatus), and gives the first reason of each kind
    in the text, escaped for markdown.

    .PARAMETER Read
    The result of Get-MtAnssiAdGhostDelegation.

    .EXAMPLE
    Format-MtAnssiAdGhostUnsettled -Read $read

    Returns '2 targets ... were not assessed: ...'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object] $Read
    )

    $items = @($Read.Account.Unsettled | Where-Object { $_ })
    $reasons = @($items.Reason | Sort-Object -Unique | ForEach-Object { Get-MtSafeMarkdown $_ })
    return "$($items.Count) delegation targets that no account of the domain holds were not " +
    "assessed, because $($reasons -join '; and because ')."
}
