function Format-MtAnssiAdRevealGap {
    <#
    .SYNOPSIS
    Writes the sentences of ANSSI-AD-066 about what it could not judge.

    .DESCRIPTION
    Names the number of read-only domain controllers that the pack's read did not return, and the
    number of reveal-list entries that could not be resolved to a SID. Each sentence appears only
    when its number is above 0; the result is empty when both are 0.

    .PARAMETER Unread
    The number of RODCs the read did not return.

    .PARAMETER Unresolved
    The number of entries without a SID.

    .EXAMPLE
    Format-MtAnssiAdRevealGap -Unread 0 -Unresolved 2

    Returns '2 entries could not be resolved to a SID ... and were not judged.'
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [int] $Unread,

        [Parameter(Mandatory)]
        [int] $Unresolved
    )

    $parts = [System.Collections.Generic.List[string]]::new()
    if ($Unread -gt 0) {
        $parts.Add("$Unread read-only domain controllers were not returned by the read.")
    }
    if ($Unresolved -gt 0) {
        $parts.Add("$Unresolved entries could not be resolved to a SID (they are outside the " +
            'collected domain) and were not judged.')
    }
    return $parts -join ' '
}
