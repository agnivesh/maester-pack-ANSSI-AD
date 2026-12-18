function Format-MtAnssiAdAdminCountNote {
    <#
    .SYNOPSIS
    Writes the notes that end the result of the adminCount check.

    .DESCRIPTION
    Gives, in order: the number of accounts not assessed and why, the doubt when no account has
    adminCount 1, the reason the other protected groups were not read, the sentence about the
    list of privileged accounts that may be incomplete, the note of the pack's read, and the
    identity that read the adminCount values.

    .PARAMETER Split
    The result of Select-MtAnssiAdAdminCountAccount.

    .PARAMETER Other
    The result of Read-MtAnssiAdOtherProtectedMember.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER Context
    The result of Get-MtAnssiAdReadContext.

    .PARAMETER HasOne
    True when the search returned an account with adminCount 1.

    .EXAMPLE
    Format-MtAnssiAdAdminCountNote -Split $split -Other $other -Privileged $privileged `
        -Context $context -HasOne $true

    Returns the notes as one text.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object] $Split,
        [Parameter(Mandatory)] [object] $Other,
        [Parameter(Mandatory)] [object] $Privileged,
        [Parameter(Mandatory)] [object] $Context,
        [Parameter(Mandatory)] [bool] $HasOne
    )

    $notes = [System.Collections.Generic.List[string]]::new()
    if ($Split.Unassessed -gt 0) {
        $notes.Add("$($Split.Unassessed) account(s) could not be assessed: the list of " +
            'privileged accounts may be incomplete, Replicator and Read-only Domain Controllers ' +
            'could not be read, their userAccountControl was not returned, or their adminCount ' +
            'is not 0 or 1.')
    }
    if (-not $HasOne) {
        $notes.Add('The search returned no account with adminCount 1, although Administrator ' +
            'and krbtgt always have it: the identity probably cannot read adminCount, and the ' +
            'accounts with adminCount 1 were not assessed.')
    }
    if ($Other.Reason) { $notes.Add($Other.Reason) }
    $unresolved = Format-MtAnssiAdUnresolvedNote -Privileged $Privileged
    if ($unresolved) { $notes.Add($unresolved) }
    if ($Privileged.ListObjectGap -and "$unresolved" -notlike "*$($Privileged.ListObjectGap)*") {
        $notes.Add($Privileged.ListObjectGap)
    }
    $notes.Add("$($Privileged.ReadNote) $($Privileged.SearchNote)".Trim())
    $notes.Add("The adminCount values were read by the pack as $($Context.SafeIdentity)." +
        $Context.CredentialNote)
    return $notes -join ' '
}
