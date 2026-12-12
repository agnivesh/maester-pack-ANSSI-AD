function Format-MtAnssiAdRevealGap {
    <#
    .SYNOPSIS
    Writes the sentences of ANSSI-AD-066 about what it could not judge.

    .DESCRIPTION
    Names the number of read-only domain controllers that the pack's read did not return, the
    number returned with an empty reveal list, and the number of reveal-list entries that could
    not be resolved to a SID. Each sentence appears only when its number is above 0; the result
    is empty when all are 0.

    .PARAMETER Unread
    The number of RODCs the read did not return.

    .PARAMETER Empty
    The number of RODCs returned with an empty list.

    .PARAMETER Unresolved
    The number of entries without a SID.

    .EXAMPLE
    Format-MtAnssiAdRevealGap -Unread 0 -Empty 0 -Unresolved 2

    Returns '2 entries could not be resolved to a SID ... and were not judged.'
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [int] $Unread,

        [Parameter(Mandatory)]
        [int] $Empty,

        [Parameter(Mandatory)]
        [int] $Unresolved
    )

    $parts = [System.Collections.Generic.List[string]]::new()
    if ($Unread -gt 0) {
        $parts.Add("$Unread read-only domain controllers were not returned by the read.")
    }
    if ($Empty -gt 0) {
        $parts.Add("$Empty read-only domain controllers returned an empty list. Windows puts the " +
            'Allowed RODC Password Replication Group in it when it installs an RODC, so the ' +
            'identity may lack read access to msDS-RevealOnDemandGroup.')
    }
    if ($Unresolved -gt 0) {
        $parts.Add("$Unresolved entries could not be resolved to a SID through the collected " +
            'users, computers and groups and were not judged: another domain is one possible ' +
            'cause, an object whose SID Maester did not return is another.')
    }
    return $parts -join ' '
}
