function Write-MtAnssiAdNeverRevealVerdict {
    <#
    .SYNOPSIS
    Writes the result of ANSSI-AD-065 and returns its verdict.

    .DESCRIPTION
    Fails when a read-only domain controller of Get-MtAnssiAdRodcNeverRevealGap was read and
    lacks a required group, with a table, and names the required groups that were not found
    among the collected groups, also for an RODC with a gap. Otherwise skips when an RODC was not
    returned by the read or a required group was not found, and passes when every RODC was
    assessed.

    .PARAMETER Controller
    The objects returned by Get-MtAnssiAdRodcNeverRevealGap.

    .PARAMETER ReadNote
    The sentence that says how the pack read the lists.

    .EXAMPLE
    Write-MtAnssiAdNeverRevealVerdict -Controller $gaps -ReadNote $note

    Returns $true, $false or $null, after it adds the result detail.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Controller,

        [Parameter(Mandatory)]
        [string] $ReadNote
    )

    $findings = @($Controller | Where-Object { $_.Read -and $_.Missing.Count -gt 0 })
    $unassessed = @($Controller | Where-Object { -not $_.Read -or $_.Unknown.Count -gt 0 })
    $unassessedText = Format-MtAnssiAdNeverRevealUnassessed -Unassessed $unassessed.Count `
        -Total $Controller.Count -Unread @($Controller | Where-Object { -not $_.Read }).Count `
        -Unknown @($Controller | ForEach-Object { $_.Unknown })
    Write-Verbose "RODCs: $($Controller.Count), with a gap: $($findings.Count)"

    if ($findings.Count -eq 0 -and $unassessed.Count -gt 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            "$unassessedText $ReadNote")
        return $null
    }
    if ($findings.Count -eq 0) {
        Add-MtTestResultDetail -Result (
            "The never-reveal lists of all $($Controller.Count) read-only domain controllers " +
            "hold the default privileged groups. An RODC that neither Maester nor the pack can " +
            "read would go unnoticed. $ReadNote")
        return $true
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable `
        -InputObject @($findings | Sort-Object -Property Name) `
        -Column ([ordered]@{
            'Read-only domain controller' = { $_.Name }
            'Missing from the list'       = { $_.Missing -join ', ' }
        })
    $note = if ($unassessed.Count -gt 0) { " $unassessedText" } else { '' }
    Add-MtTestResultDetail -Result (
        "$($findings.Count) of $($Controller.Count) read-only domain controllers do not deny " +
        'secret caching to all the default privileged groups. Members of a missing group can ' +
        "have their password cached on the RODC.$note $ReadNote`n`n$table")
    return $false
}
