function Format-MtAnssiAdGhostUnsettled {
    <#
    .SYNOPSIS
    Writes the sentence that counts the delegation targets whose absence proves nothing.

    .DESCRIPTION
    Counts the targets that no account of the domain holds and that could not be called
    unregistered (Get-MtAnssiAdDelegationTargetStatus), and gives the first reason of each kind
    in the text, escaped for markdown, then lists up to 10 of them as account -> target and says
    how many more there are.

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
    $text = "$($items.Count) delegation targets that no account of the domain holds were not " +
    "assessed, because $($reasons -join '; and because ')."
    $lines = @($items | Select-Object -First 10 | ForEach-Object {
            "- $(Get-MtSafeMarkdown $_.Account) -> $(Get-MtSafeMarkdown $_.Target)" })
    if ($items.Count -gt 10) { $lines += "- and $($items.Count - 10) more" }
    return "$text`n`n$($lines -join "`n")`n`n"
}
