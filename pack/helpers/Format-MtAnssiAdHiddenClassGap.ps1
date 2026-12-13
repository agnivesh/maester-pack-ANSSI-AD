function Format-MtAnssiAdHiddenClassGap {
    <#
    .SYNOPSIS
    Says how many objects were not assessed because they hide their class.

    .DESCRIPTION
    Returns an empty string for 0; otherwise a sentence with the number, followed by a space.
    The check must not pass then: one of these objects may be one that it judges.

    .PARAMETER Count
    The number of objects returned without objectClass.

    .PARAMETER Kind
    What they may be, in the plural and without article, for example 'display specifiers'.

    .EXAMPLE
    Format-MtAnssiAdHiddenClassGap -Count 2 -Kind 'display specifiers'

    Returns 'Not assessed: 2 objects that hide their class ... may be display specifiers. '.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [int] $Count,

        [Parameter(Mandatory)]
        [string] $Kind
    )

    if ($Count -eq 0) { return '' }
    return "Not assessed: $Count objects that hide their class from the identity and may be " +
    "$Kind. "
}
