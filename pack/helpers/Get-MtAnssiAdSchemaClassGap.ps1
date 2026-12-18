function Get-MtAnssiAdSchemaClassGap {
    <#
    .SYNOPSIS
    Says what the check of possible superiors could not assess, and what it left out.

    .DESCRIPTION
    Returns Gap, a text that is empty when every schema class was assessed: objects that hide
    their class, List Object mode, and classes whose superclasses or name were not returned. It
    also returns Default, a sentence for the group managed service account class of Windows that
    was seen and left out (Test-MtAnssiAdSchemaDefaultClass), empty when it was not seen.

    .PARAMETER Found
    The result of Find-MtAnssiAdSchemaClassBelowComputer.

    .PARAMETER HiddenCount
    The number of objects of the schema partition that hide their class.

    .PARAMETER ListObjectGap
    The text of Get-MtAnssiAdListObjectGap, empty when List Object mode is off.

    .EXAMPLE
    Get-MtAnssiAdSchemaClassGap -Found $found -HiddenCount 0 -ListObjectGap ''

    Returns Gap and Default, both empty when nothing was left out.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [pscustomobject] $Found,

        [Parameter(Mandatory)]
        [int] $HiddenCount,

        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $ListObjectGap
    )

    $gap = (Format-MtAnssiAdHiddenClassGap -Count $HiddenCount `
            -Kind 'classes of the schema') + $ListObjectGap
    if ($Found.Unassessed.Count -gt 0) {
        $gap += "Not assessed: $($Found.Unassessed.Count) schema classes whose superclasses or " +
        'name were not returned, or whose name another class has too. '
    }
    $default = ''
    if ($Found.Default.Count -gt 0) {
        $default = 'The group managed service account class of Windows, which may be created ' +
        'below a computer object by default, was seen and left out. '
    }
    return [pscustomobject]@{ Gap = $gap; Default = $default }
}
