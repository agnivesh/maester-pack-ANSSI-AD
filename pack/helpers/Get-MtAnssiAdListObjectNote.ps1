function Get-MtAnssiAdListObjectNote {
    <#
    .SYNOPSIS
    Gives the sentence about List Object mode for the result of a check that found something.

    .DESCRIPTION
    Returns the Gap or the Note of Get-MtAnssiAdListObjectGap, of which at most one is set, or an
    empty string when dSHeuristics leaves the mode off.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Configuration category.

    .EXAMPLE
    Get-MtAnssiAdListObjectNote -State $adState

    Returns a sentence, or an empty string.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [object] $State
    )

    $listObject = Get-MtAnssiAdListObjectGap -State $State
    return "$($listObject.Gap)$($listObject.Note)"
}
