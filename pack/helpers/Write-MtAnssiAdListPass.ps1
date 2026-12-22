function Write-MtAnssiAdListPass {
    <#
    .SYNOPSIS
    Passes a check that found nothing wrong in a list of objects, unless one may be hidden.

    .DESCRIPTION
    For the checks that judge every object of a kind (accounts, computers, groups or trusts).
    When List Object mode is on, or Maester did not return the configuration that tells, an
    object with the defect can be missing from the list without a trace: the check is then
    skipped, with what was found and the reason. Otherwise it passes, and the result names the
    doubt that Get-MtAnssiAdListObjectGap gives when dSHeuristics returned no value.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Configuration category.

    .PARAMETER Result
    The result of the check when it passes.

    .PARAMETER Severity
    The severity to report with the pass, for a check that grades its findings.

    .PARAMETER Table
    A markdown table that belongs to the result. It is written after every sentence.

    .EXAMPLE
    Write-MtAnssiAdListPass -State $adState -Result 'No account has the flag.'

    Returns $true or $null, after it adds the result detail.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [object] $State,

        [Parameter(Mandatory)]
        [string] $Result,

        [string] $Severity,

        [string] $Table
    )

    $listObject = Get-MtAnssiAdListObjectGap -State $State
    if ($listObject.Gap) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            'Based only on the objects returned by the search: ' +
            "$Result $($listObject.Gap)$Table")
        return $null
    }
    $grade = if ($Severity) { @{ Severity = $Severity } } else { @{} }
    Add-MtTestResultDetail @grade -Result ("$Result $($listObject.Note)".TrimEnd() + $Table)
    return $true
}
