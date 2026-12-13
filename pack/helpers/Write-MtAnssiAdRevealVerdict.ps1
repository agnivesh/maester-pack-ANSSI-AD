function Write-MtAnssiAdRevealVerdict {
    <#
    .SYNOPSIS
    Writes the result of ANSSI-AD-066 and returns its verdict.

    .DESCRIPTION
    Fails when a read-only domain controller of Get-MtAnssiAdRodcRevealRisk was read and its
    reveal list holds an entry with a RID below 1000, with a table, and gives the number of
    RODCs that could not be fully assessed, an RODC with a finding included. Otherwise skips when
    an RODC was not returned by the read, returned an empty list, or has an entry that could not
    be resolved, or when Gap is set, and passes when every RODC was assessed.

    .PARAMETER Controller
    The objects returned by Get-MtAnssiAdRodcRevealRisk.

    .PARAMETER ReadNote
    The sentence that says how the pack read the lists.

    .PARAMETER Gap
    The sentence of Get-MtAnssiAdListObjectGap that keeps the check from passing, or empty: an RODC
    may then be hidden. It is named with a finding too.

    .EXAMPLE
    Write-MtAnssiAdRevealVerdict -Controller $risks -ReadNote $note

    Returns $true, $false or $null, after it adds the result detail.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Controller,

        [Parameter(Mandatory)]
        [string] $ReadNote,

        [AllowEmptyString()]
        [string] $Gap = ''
    )

    $findings = @($Controller | Where-Object { $_.Risky.Count -gt 0 })
    $unassessed = @($Controller | Where-Object {
            -not $_.Read -or $_.Empty -or $_.Unresolved -gt 0 })
    $unread = @($Controller | Where-Object { -not $_.Read }).Count
    $unresolved = [int]($Controller | Measure-Object -Property Unresolved -Sum).Sum
    $empty = @($Controller | Where-Object { $_.Empty }).Count
    $gapText = Format-MtAnssiAdRevealGap -Unread $unread -Empty $empty -Unresolved $unresolved
    $unassessedText = "$($unassessed.Count) of $($Controller.Count) read-only domain " +
    "controllers could not be fully assessed. $gapText"
    Write-Verbose "RODCs: $($Controller.Count), with a privileged entry: $($findings.Count)"

    $open = @(if ($unassessed.Count -gt 0) { $unassessedText }; if ($Gap) { $Gap }) -join ' '
    $tail = "$open $ReadNote".Trim()

    if ($findings.Count -eq 0 -and $open) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $tail
        return $null
    }
    if ($findings.Count -eq 0) {
        Add-MtTestResultDetail -Result (
            "The reveal lists of all $($Controller.Count) read-only domain controllers hold no " +
            'account or group with a RID below 1000, apart from the Allowed RODC Password ' +
            "Replication Group of the domain (RID 571), which is accepted. An RODC that neither " +
            "Maester nor the pack can read would go unnoticed. $ReadNote")
        return $true
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable `
        -InputObject @($findings | Sort-Object -Property Name) `
        -Column ([ordered]@{
            'Read-only domain controller' = { $_.Name }
            'Privileged entries'          = { $_.Risky -join ', ' }
        })
    Add-MtTestResultDetail -Result (
        "$($findings.Count) of $($Controller.Count) read-only domain controllers may cache the " +
        "password of a built-in, usually privileged, account or group. $tail`n`n$table")
    return $false
}
