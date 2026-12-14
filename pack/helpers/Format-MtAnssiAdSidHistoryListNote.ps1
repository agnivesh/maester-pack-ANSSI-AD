function Format-MtAnssiAdSidHistoryListNote {
    <#
    .SYNOPSIS
    Says how far the privileged accounts and groups of the domain were compared with a SID history.

    .DESCRIPTION
    A complete list is stated, with the note of the pack's read. A list that may be incomplete is
    stated with the cause (Format-MtAnssiAdUnresolvedNote) and the consequence: a SID history that
    holds an account or group missing from it is not found. A list that could not be made is
    stated with its reason: only the well-known SIDs and the domain SIDs below RID 1000 were
    checked. The list never takes away a finding and never skips the test.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .EXAMPLE
    Format-MtAnssiAdSidHistoryListNote -Privileged $privileged

    Returns the sentence.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [object] $Privileged
    )

    if ($Privileged.Reason) {
        return 'The privileged accounts and groups of this domain could not be listed: ' +
        "$($Privileged.Reason) Only well-known SIDs and domain SIDs with a relative identifier " +
        'below 1000 were checked.'
    }
    $parts = @(
        'The SIDs of the privileged accounts and groups of this domain were compared with the ' +
        'SID histories.'
        ([string]$Privileged.ReadNote).Trim()
        ([string]$Privileged.SearchNote).Trim()
    )
    $note = ($parts | Where-Object { $_ }) -join ' '
    if ($Privileged.Complete) { return $note }

    return "$note The list may be incomplete, so a SID history that holds a privileged account " +
    'or group missing from it was not found. ' +
    (Format-MtAnssiAdUnresolvedNote -Privileged $Privileged)
}
