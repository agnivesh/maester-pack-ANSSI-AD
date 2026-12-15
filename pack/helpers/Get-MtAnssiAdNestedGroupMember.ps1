function Get-MtAnssiAdNestedGroupMember {
    <#
    .SYNOPSIS
    Expands nested group members starting from direct members of a group.

    .DESCRIPTION
    Walks nested groups breadth-first using Get-MtAnssiAdGroupMember, tracking visited
    group SIDs and distinguished names in HashSet[string] collections to prevent infinite
    loops on cyclic group memberships. Returns all discovered direct and nested members.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .PARAMETER RootSid
    The SID of the root group whose direct members are being expanded.

    .PARAMETER RootDn
    The distinguished name of the root group.

    .PARAMETER DirectMember
    The direct members returned by Get-MtAnssiAdGroupMember for the root group.

    .EXAMPLE
    Get-MtAnssiAdNestedGroupMember -Evidence $ev -RootSid 'S-1-5-32-554' -RootDn $dn `
        -DirectMember $m

    Returns all direct and nested members of the group.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $Evidence,

        [Parameter(Mandatory)]
        [string] $RootSid,

        [Parameter(Mandatory)]
        [string] $RootDn,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $DirectMember
    )

    $comparer = [System.StringComparer]::OrdinalIgnoreCase
    $visitedSids = [System.Collections.Generic.HashSet[string]]::new($comparer)
    $visitedDns = [System.Collections.Generic.HashSet[string]]::new($comparer)
    $null = $visitedSids.Add($RootSid)
    $null = $visitedSids.Add('S-1-5-7')
    $null = $visitedDns.Add($RootDn)

    $allMembers = [System.Collections.Generic.List[object]]::new()
    $queue = [System.Collections.Generic.Queue[object]]::new()
    foreach ($member in $DirectMember) {
        $allMembers.Add($member)
        $queue.Enqueue($member)
    }

    $incomplete = $false
    while ($queue.Count -gt 0) {
        $current = $queue.Dequeue()
        if (-not (Test-MtAnssiAdSecurityGroupCandidate -Member $current)) { continue }
        if (-not $visitedSids.Add($current.Sid)) { continue }
        $nested = Get-MtAnssiAdGroupMember -Evidence $Evidence -Sid $current.Sid
        if ($nested -and $visitedDns.Add($nested.DistinguishedName)) {
            $childIncomplete = Expand-MtAnssiAdNestedGroupChild -Group $nested `
                -AllMembers $allMembers -Queue $queue
            $incomplete = $incomplete -or $childIncomplete
        }
    }

    return [pscustomobject]@{
        Member     = @($allMembers)
        Incomplete = $incomplete
    }
}
