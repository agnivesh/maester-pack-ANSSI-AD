function Write-MtAnssiAdResourceDelegationVerdict {
    <#
    .SYNOPSIS
    Writes the result of ANSSI-AD-009 and returns its verdict.

    .DESCRIPTION
    Fails when Read-MtAnssiAdResourceDelegation found a domain controller, a krbtgt account or
    another privileged account, with a table, and gives the number of objects whose account name
    was not read. Otherwise skips when there are such objects, since one of them could be a
    krbtgt account, or when another object could belong to a privileged account the pack does
    not know (TargetGap, which ReadNote states). Passes when neither is the case.

    .PARAMETER Read
    The object returned by Read-MtAnssiAdResourceDelegation, without a Reason.

    .EXAMPLE
    Write-MtAnssiAdResourceDelegationVerdict -Read $read

    Returns $true, $false or $null, after it adds the result detail.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [object] $Read
    )

    $findings = @($Read.Account | Where-Object { $_.Type })
    $unassessed = @($Read.Account).Count - $findings.Count
    $note = $Read.ReadNote
    $extraGap = @($Read.ListObjectGap | Where-Object { $_ } |
            Where-Object { -not $note.Contains($_) }) -join ' '
    $note = @($extraGap, $note | Where-Object { $_ }) -join ' '
    if ($unassessed -gt 0) {
        $note = "$unassessed of $($Read.RowCount) objects with " +
        'msDS-AllowedToActOnBehalfOfOtherIdentity could not be assessed: their account name ' +
        "was not read, so one of them could be a krbtgt account. $note"
    }
    Write-Verbose "Privileged accounts with resource-based delegation: $($findings.Count)"

    if ($findings.Count -eq 0 -and ($unassessed -gt 0 -or $Read.TargetGap -or
            $Read.ListObjectGap)) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $note
        return $null
    }
    if ($findings.Count -eq 0) {
        Add-MtTestResultDetail -Result (
            "None of the $($Read.ControllerCount) domain controllers, nor a krbtgt account, nor " +
            "another privileged account, allows resource-based constrained delegation. $note")
        return $true
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable `
        -InputObject @($findings | Sort-Object -Property Type, Name) `
        -Column ([ordered]@{
            'Account'                 = { $_.Name }
            'Type'                    = { $_.Type }
            'Descriptor size (bytes)' = { $_.Size }
        })
    Add-MtTestResultDetail -Result (
        "$($findings.Count) privileged accounts allow resource-based constrained delegation. " +
        'The accounts their descriptor allows can obtain tickets to them on behalf of any user ' +
        'and take over the domain. The test does not list the accounts the descriptor allows: ' +
        'read them with the PrincipalsAllowedToDelegateToAccount property of Get-ADComputer or ' +
        "Get-ADUser. $note`n`n$table")
    return $false
}
