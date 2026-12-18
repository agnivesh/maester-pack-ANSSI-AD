function Get-MtAnssiAdGhostOpenText {
    <#
    .SYNOPSIS
    Lists the sentences about what ANSSI-AD-102 could not assess.

    .DESCRIPTION
    One sentence for the accounts that came back without delegation targets, and one for the
    targets that nobody holds and that could not be called unregistered
    (Format-MtAnssiAdGhostUnsettled). Returns nothing when everything was assessed.

    .PARAMETER Read
    The result of Get-MtAnssiAdGhostDelegation.

    .EXAMPLE
    Get-MtAnssiAdGhostOpenText -Read $read

    Returns the sentences.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)] [object] $Read
    )

    $open = [System.Collections.Generic.List[string]]::new()
    if ($Read.Unread -gt 0) {
        $open.Add("$($Read.Unread) accounts were returned without their msDS-AllowedToDelegateTo " +
            'values and were not assessed.')
    }
    if (@($Read.Account.Unsettled | Where-Object { $_ }).Count -gt 0) {
        $open.Add((Format-MtAnssiAdGhostUnsettled -Read $Read))
    }
    return $open.ToArray()
}
