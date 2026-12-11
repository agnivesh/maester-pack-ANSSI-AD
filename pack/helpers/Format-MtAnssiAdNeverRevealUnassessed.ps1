function Format-MtAnssiAdNeverRevealUnassessed {
    <#
    .SYNOPSIS
    Writes the sentence of ANSSI-AD-065 about the read-only domain controllers not assessed.

    .DESCRIPTION
    An RODC cannot be assessed when the pack's read did not return it, or when a required group
    was not found among the collected groups. The sentence gives their number and names the
    required groups that were not found, once each.

    .PARAMETER Unassessed
    The number of RODCs not assessed.

    .PARAMETER Total
    The number of RODCs.

    .PARAMETER Unknown
    The names of the required groups that were not found, with repeats.

    .EXAMPLE
    Format-MtAnssiAdNeverRevealUnassessed -Unassessed 1 -Total 2 -Unknown 'Backup Operators'

    Returns '1 of 2 read-only domain controllers could not be fully assessed: ...'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [int] $Unassessed,

        [Parameter(Mandatory)]
        [int] $Total,

        [AllowNull()] [AllowEmptyCollection()]
        [string[]] $Unknown
    )

    $names = @($Unknown | Where-Object { $_ } | Select-Object -Unique)
    $text = "$Unassessed of $Total read-only domain controllers could not be fully assessed: " +
    'the read did not return them'
    if ($names.Count -gt 0) {
        $text += ', or the collected groups do not hold ' + ($names -join ', ')
    }
    return "$text."
}
