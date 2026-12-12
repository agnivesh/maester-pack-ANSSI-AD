function Format-MtAnssiAdAdminCountCause {
    <#
    .SYNOPSIS
    Writes the possible causes of the adminCount findings of ANSSI-AD-051.

    .DESCRIPTION
    A value other than 1 was written by someone. An unset value may have been cleared, but can
    also mean that SDProp, which sets adminCount every 60 minutes by default, has not reached the
    account yet, or that dSHeuristics excludes the group from the protection. Returns a sentence
    for each kind present among the findings, each with a space before it.

    .PARAMETER Split
    The result of Select-MtAnssiAdAdminCountGap (Finding, Inferred).

    .EXAMPLE
    Format-MtAnssiAdAdminCountCause -Split $split

    Returns the sentences, or ''.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [object] $Split
    )

    $cause = ''
    if (@($Split.Finding).Count -gt $Split.Inferred) {
        $cause = ' Someone may have changed it, possibly to hide the account from tools that ' +
        'look for adminCount.'
    }
    if ($Split.Inferred -gt 0) {
        $cause += " $($Split.Inferred) of them were returned without adminCount, taken as " +
        'unset because the same read returned it for other accounts. Someone may have cleared ' +
        'it, or the SDProp process, which runs every 60 minutes by default, has not reached ' +
        'the account yet, or dSHeuristics excludes the group from the protection.'
    }
    return $cause
}
