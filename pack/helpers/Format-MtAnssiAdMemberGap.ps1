function Format-MtAnssiAdMemberGap {
    <#
    .SYNOPSIS
    Says what is missing from the members read of a group, or nothing.

    .DESCRIPTION
    Returns a text for the result, empty when nothing is known to be missing, that gives:

    - the number of members that only the memberOf search found: the member attribute of the group
      is then hidden from the identity, at least in part, so members that this search cannot find
      may be missing;
    - the number of members held in the domain whose SID was not read.

    .PARAMETER HiddenCount
    The HiddenCount of the group returned by Get-MtAnssiAdGroupMember.

    .PARAMETER UnreadCount
    The number of members held in the domain whose SID was not read.

    .EXAMPLE
    Format-MtAnssiAdMemberGap -HiddenCount 0 -UnreadCount 0

    Returns ''.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [int] $HiddenCount,

        [Parameter(Mandatory)]
        [int] $UnreadCount
    )

    $gap = ''
    if ($HiddenCount -gt 0) {
        $gap += 'The group does not list every member to the identity, so others may be missing. ' +
        "Members found only by their memberOf attribute: $HiddenCount. "
    }
    if ($UnreadCount -gt 0) {
        $gap += 'Members held in the domain whose SID could not be read were not assessed: ' +
        "$UnreadCount (the identity may lack read access to them). "
    }
    return $gap
}
