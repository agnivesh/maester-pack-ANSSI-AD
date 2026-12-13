function Format-MtAnssiAdPrivilegedTargetGap {
    <#
    .SYNOPSIS
    Says why a delegation target could belong to a privileged account the pack does not know.

    .DESCRIPTION
    Returns an empty string when the list of privileged accounts is complete, or when the domain
    has no delegation: no target is then left to judge. In List Object mode, an account with a
    delegation can be hidden as well, so the sentence about the mode is returned even then.
    Otherwise returns why the privileged accounts could not be listed, or the note of
    Format-MtAnssiAdUnresolvedNote.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER DelegationCount
    The number of accounts with a delegation that the pack read.

    .EXAMPLE
    Format-MtAnssiAdPrivilegedTargetGap -Privileged $privileged -DelegationCount $rows.Count

    Returns '' or the sentences.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object] $Privileged,
        [Parameter(Mandatory)] [int] $DelegationCount
    )

    if ($DelegationCount -eq 0) { return [string]$Privileged.ListObjectGap }
    if ($Privileged.Reason) {
        return 'Privileged accounts other than domain controllers and krbtgt were not assessed. ' +
        $Privileged.Reason
    }
    return Format-MtAnssiAdUnresolvedNote -Privileged $Privileged
}
