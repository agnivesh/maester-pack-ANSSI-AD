function Format-MtAnssiAdUnreadOwnerNote {
    <#
    .SYNOPSIS
    Writes the sentences for a result that say how many owners were not assessed, and why.

    .DESCRIPTION
    Gives the number of objects not assessed, then how many of them hide their class, then how
    many have an owner with RID 519 while the SID of the forest root domain is not known. A
    sentence is left out when its number is 0; the text is empty when every owner was assessed.
    It ends with a space, so that another sentence can follow.

    .PARAMETER Count
    The number of objects not assessed.

    .PARAMETER HiddenCount
    How many of them hide their class.

    .PARAMETER UnknownCount
    How many of them have an owner with RID 519 of an unknown domain.

    .PARAMETER RootProblem
    Why the SID of the forest root domain is not known, escaped for markdown.

    .EXAMPLE
    Format-MtAnssiAdUnreadOwnerNote -Count 2 -HiddenCount 1 -UnknownCount 0 -RootProblem ''

    Returns two sentences.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [int] $Count,

        [Parameter(Mandatory)]
        [int] $HiddenCount,

        [Parameter(Mandatory)]
        [int] $UnknownCount,

        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $RootProblem
    )

    $note = ''
    if ($Count -gt 0) {
        $note = "Objects whose owner could not be read or judged were not assessed: $Count. "
    }
    if ($HiddenCount -gt 0) {
        $note += "Of these, $HiddenCount hide their class (objectClass) from the identity that " +
        'read: an owner can do that with a deny entry. '
    }
    if ($UnknownCount -gt 0) {
        $note += "Of these, $UnknownCount have an owner with RID 519, which is expected only " +
        "for the forest root domain. $RootProblem "
    }
    return $note
}
