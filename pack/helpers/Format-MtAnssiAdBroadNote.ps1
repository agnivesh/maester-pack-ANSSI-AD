function Format-MtAnssiAdBroadNote {
    <#
    .SYNOPSIS
    Writes the sentence that says which groups of ordinary accounts a privileged group holds.

    .DESCRIPTION
    Such a nesting makes ordinary accounts, computers or guests privileged. The checks of
    permissions still treat them as ordinary, and the reader needs to know why. Returns an empty
    string when there is none; otherwise one sentence per pair of groups, escaped, and the rule.

    .PARAMETER Broad
    The Broad list of Get-MtAnssiAdTrustedReach.

    .PARAMETER Principal
    The collected users, computers and groups, which give the names.

    .EXAMPLE
    Format-MtAnssiAdBroadNote -Broad $reach.Broad -Principal $principal

    Returns 'Domain Users is nested in the privileged group Print Operators. ...'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Broad,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Principal
    )

    if ($Broad.Count -eq 0) { return '' }
    $name = Get-MtAnssiAdTrusteeName -Principal $Principal
    $pair = foreach ($item in $Broad) {
        $label = @($name[$item.Sid], $item.Sid).Where({ $_ }, 'First')[0]
        "$(Get-MtSafeMarkdown $label) is nested in the privileged group " +
        "$(Get-MtSafeMarkdown $item.Group)."
    }
    return "$(@($pair | Sort-Object -Unique) -join ' ') This makes whoever is in it, or uses it, " +
    'privileged, and must be repaired first. Their rights are still judged here as those of ' +
    'ordinary accounts.'
}
