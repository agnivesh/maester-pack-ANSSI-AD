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
    $unassessedItems = @($Read.Account | Where-Object { -not $_.Type })
    $unassessed = $unassessedItems.Count
    $note = $Read.ReadNote
    $extraGap = @($Read.ListObjectGap | Where-Object { $_ } |
            Where-Object { -not $note.Contains($_) }) -join ' '
    $note = @($extraGap, $note | Where-Object { $_ }) -join ' '
    if ($unassessed -gt 0) {
        $why = @{
            'Name'       = 'their account name was not read, so one of them could be a krbtgt ' +
            'account'
            'Descriptor' = 'their security descriptor could not be parsed'
            'DenyGroup'  = 'an earlier deny entry for a group may cancel an allowed account, ' +
            'and whether that account belongs to the group was not assessed'
        }
        $reasons = @($unassessedItems.UnassessedReason | Select-Object -Unique)
        $detail = @($reasons | ForEach-Object { $why[$_] } | Where-Object { $_ }) -join ' or '
        if (-not $detail) { $detail = $why['Name'] }
        $note = "$unassessed of $($Read.RowCount) objects with " +
        "msDS-AllowedToActOnBehalfOfOtherIdentity could not be assessed: $detail. $note"
    }
    $partial = @($findings | Where-Object { $_.UnassessedReason -eq 'DenyGroup' })
    if ($partial.Count -gt 0) {
        $note = "$note An earlier deny entry for a group may cancel an allowed account on " +
        'the same descriptor, and whether that account belongs to the group was not assessed.'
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
            'Allowed principals'      = { $_.AllowedPrincipals -join ', ' }
            'Descriptor size (bytes)' = { $_.Size }
        })
    Add-MtTestResultDetail -Result (
        "$($findings.Count) privileged accounts allow resource-based constrained delegation. " +
        'The accounts their descriptor allows can obtain tickets to them on behalf of any user ' +
        "and take over the domain. $note`n`n$table")
    return $false
}
