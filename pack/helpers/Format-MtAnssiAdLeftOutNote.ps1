function Format-MtAnssiAdLeftOutNote {
    <#
    .SYNOPSIS
    Says how many objects that hide their class the check of object owners left out, and why.

    .DESCRIPTION
    Returns an empty string for 0; otherwise the number, what these objects are
    (Test-MtAnssiAdHiddenClassRelevant) and what that does not prove, followed by a space.

    .PARAMETER Count
    The LeftOutCount of Search-MtAnssiAdObjectOwner.

    .EXAMPLE
    Format-MtAnssiAdLeftOutNote -Count 2

    Returns 'Left out: 2 objects that hide their class ...'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [int] $Count
    )

    if ($Count -eq 0) { return '' }
    return "Left out: $Count objects that hide their class and SID where Windows hides it by " +
    'default: below CN=System, in the quota, TPM and infrastructure containers, or named like ' +
    'the BitLocker data of a computer. The place or name is no proof that none is a user, ' +
    'group, computer, organizational unit or GPO. '
}
