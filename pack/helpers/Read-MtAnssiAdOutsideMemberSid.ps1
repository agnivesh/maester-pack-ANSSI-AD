function Read-MtAnssiAdOutsideMemberSid {
    <#
    .SYNOPSIS
    Reads the SIDs of the members that a group has from other domains of the forest.

    .DESCRIPTION
    A search finds the members held in the domain only, so Get-MtAnssiAdGroupMember gives no SID
    for the others. Reads the member attribute of the group again with extended names, which hold
    the SID (Search-MtAnssiAdDnReference). Does not search when the group has no such member.

    Returns Sid, the SIDs read; UnreadCount, the number of these members without one; and Note, a
    markdown-safe sentence when there are any, empty otherwise. When the search fails, all of
    them count as not read and Note gives the error.

    .PARAMETER Group
    The group, as Get-MtAnssiAdGroupMember returns it.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .EXAMPLE
    Read-MtAnssiAdOutsideMemberSid -Group $read.Group -Evidence $adState.ProtocolEvidence

    Returns the SID of Enterprise Admins of the forest root, for example.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $Group,

        [Parameter(Mandatory)] [AllowNull()]
        [object] $Evidence
    )

    $result = [pscustomobject]@{ Sid = @(); UnreadCount = 0; Note = '' }
    $outside = @($Group.Member | Where-Object { -not $_.IsInDomain })
    if ($outside.Count -eq 0) { return $result }

    $sidByDn = @{}
    $cause = ''
    try {
        $rows = Search-MtAnssiAdDnReference -Evidence $Evidence -Scope Base `
            -SearchBase $Group.DistinguishedName -Filter '(objectClass=*)' -Attribute 'member'
        foreach ($item in $rows.Reference) { $sidByDn[$item.DistinguishedName] = $item.Sid }
    } catch {
        $message = ConvertTo-MtAnssiAdOneLine -Text $_.Exception.Message -MaxLength 300
        $cause = ": $(Get-MtSafeMarkdown $message)"
    }
    $result.Sid = @($outside | ForEach-Object { $sidByDn[$_.DistinguishedName] } |
            Where-Object { $_ })
    $result.UnreadCount = $outside.Count - $result.Sid.Count
    if ($result.UnreadCount -gt 0) {
        $result.Note = "The group has members of other domains, and for $($result.UnreadCount) " +
        "of them the SID was not read$cause. "
    }
    return $result
}
