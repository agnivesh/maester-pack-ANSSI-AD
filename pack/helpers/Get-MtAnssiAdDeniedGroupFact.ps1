function Get-MtAnssiAdDeniedGroupFact {
    <#
    .SYNOPSIS
    Finds the default members that the Denied RODC Password Replication Group lacks for certain.

    .DESCRIPTION
    Compares the SIDs of the direct members with the default members
    (Get-MtAnssiAdDeniedGroupGap). In a child domain, the SIDs of members of other domains are
    read first (Read-MtAnssiAdOutsideMemberSid).

    Each member whose SID was not read could be a default member that seems missing: one held in
    the domain, a default member of the domain; one of another domain, Schema Admins or
    Enterprise Admins of the forest root. Returns Missing, the default members not found;
    CertainCount, how many of them are missing whatever the unread members are; and Note, what
    was not read of the members of other domains.

    .PARAMETER Read
    The result of Read-MtAnssiAdGroupMember for the group.

    .PARAMETER Scope
    The result of Get-MtAnssiAdDeniedGroupScope.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .EXAMPLE
    Get-MtAnssiAdDeniedGroupFact -Read $read -Scope $scope -Evidence $adState.ProtocolEvidence

    Returns Missing, CertainCount and Note.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Read,
        [Parameter(Mandatory)] [object] $Scope,
        [Parameter(Mandatory)] [AllowNull()] [object] $Evidence
    )

    $outside = [pscustomobject]@{ Sid = @(); UnreadCount = 0; Note = '' }
    if ($Scope.ForestRootSid -and $Scope.ForestRootSid -ne $Scope.DomainSid) {
        $outside = Read-MtAnssiAdOutsideMemberSid -Group $Read.Group -Evidence $Evidence
    }
    $missing = @(Get-MtAnssiAdDeniedGroupGap -DomainSid $Scope.DomainSid `
            -MemberSid (@($Read.Group.Member.Sid) + $outside.Sid) `
            -ForestRootSid $Scope.ForestRootSid)
    $own = @($missing | Where-Object { $_.Sid -like "$($Scope.DomainSid)-*" }).Count
    return [pscustomobject]@{
        Missing      = $missing
        CertainCount = [Math]::Max(0, $own - $Read.Unread.Count) +
        [Math]::Max(0, $missing.Count - $own - $outside.UnreadCount)
        Note         = $outside.Note
    }
}
