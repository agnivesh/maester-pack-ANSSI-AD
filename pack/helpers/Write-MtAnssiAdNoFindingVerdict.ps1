function Write-MtAnssiAdNoFindingVerdict {
    <#
    .SYNOPSIS
    Writes the result of a check that found nothing: a pass, or a skip when something is missing.

    .DESCRIPTION
    Without a gap, the check passes with the text. With one, something that the verdict needs was
    not assessed: the check is skipped with the same text, which must hold the gap.

    .PARAMETER Text
    The result, as markdown.

    .PARAMETER Gap
    What was not assessed. Empty when everything was.

    .EXAMPLE
    return Write-MtAnssiAdNoFindingVerdict -Text "No group loops. $gap" -Gap $gap

    Returns $true, or nothing when $gap is not empty, after it adds the result detail.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [string] $Text,

        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $Gap
    )

    if ($Gap) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $Text
        return $null
    }
    Add-MtTestResultDetail -Result $Text
    return $true
}
