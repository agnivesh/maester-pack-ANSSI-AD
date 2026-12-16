function Test-MtAnssiAdSecurityGroupCandidate {
    <#
    .SYNOPSIS
    Returns whether a group member should be queried as a nested security group.

    .DESCRIPTION
    Rejects members without a SID, members whose objectClass is known and does not include
    group, and groups whose groupType lacks the security-enabled flag (0x80000000).

    .PARAMETER Member
    The member object returned by Get-MtAnssiAdGroupMember.

    .EXAMPLE
    Test-MtAnssiAdSecurityGroupCandidate -Member $member

    Returns $true when the member may be a security group, $false otherwise.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [object] $Member
    )

    if (-not $Member.Sid) { return $false }
    if ($Member.ObjectClass -and $Member.ObjectClass -notcontains 'group') { return $false }
    if ($null -ne $Member.GroupType -and
        ([int64]$Member.GroupType -band 0x80000000L) -eq 0) {
        return $false
    }
    return $true
}
