function Expand-MtAnssiAdNestedGroupChild {
    <#
    .SYNOPSIS
    Collects members from a nested security group and reports whether the read is incomplete.

    .DESCRIPTION
    Skips distribution groups (groupType without 0x80000000): they cannot be used as a security
    principal, so their members gain no access through them. A group whose groupType could not
    be read is not expanded and counts as incomplete, since it may be a security group. Enriches
    each member with ContainingGroup, appends it to AllMembers and enqueues it for further
    expansion. Returns $true when the read is incomplete: the group has HiddenCount above 0, any
    domain member without a SID, no readable groupType, or no member at all (an identity that
    cannot read the member attribute or the memberOf of the members sees the group as empty).

    .PARAMETER Group
    The group object returned by Get-MtAnssiAdGroupMember.

    .PARAMETER AllMembers
    The list accumulating all discovered members.

    .PARAMETER Queue
    The breadth-first traversal queue.

    .EXAMPLE
    Expand-MtAnssiAdNestedGroupChild -Group $nested -AllMembers $all -Queue $queue

    Returns $true if the group's membership is incomplete, $false otherwise.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [object] $Group,

        [Parameter(Mandatory)]
        [System.Collections.Generic.List[object]] $AllMembers,

        [Parameter(Mandatory)]
        [System.Collections.Generic.Queue[object]] $Queue
    )

    if ($null -eq $Group.GroupType) { return $true }
    if (([int64]$Group.GroupType -band 0x80000000L) -eq 0) {
        return $false
    }

    $incomplete = $Group.HiddenCount -gt 0 -or @($Group.Member).Count -eq 0
    foreach ($child in $Group.Member) {
        if ($null -eq $child.Sid -and $child.IsInDomain -ne $false) {
            $incomplete = $true
        }
        $enriched = $child | Add-Member -NotePropertyName ContainingGroup `
            -NotePropertyValue $Group.DistinguishedName -Force -PassThru
        $AllMembers.Add($enriched)
        $Queue.Enqueue($enriched)
    }
    return $incomplete
}
