function Format-MtAnssiAdBitLockerNote {
    <#
    .SYNOPSIS
    Says how many objects the check of object owners left out as BitLocker recovery data.

    .DESCRIPTION
    Returns an empty string for 0; otherwise the number and the reason, followed by a space.

    .PARAMETER Count
    The BitLockerCount of Search-MtAnssiAdObjectOwner.

    .EXAMPLE
    Format-MtAnssiAdBitLockerNote -Count 2

    Returns 'Left out: 2 objects below a computer ...'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [int] $Count
    )

    if ($Count -eq 0) { return '' }
    return "Left out: $Count objects below a computer that hide their class and SID and are " +
    'named like BitLocker recovery data, which Windows hides from ordinary accounts. The name ' +
    'is no proof: an identity that can read their class can tell. '
}
