function Read-MtAnssiAdGroupMemberMap {
    <#
    .SYNOPSIS
    Reads the members of every group and the primary group of every user, once per run.

    .DESCRIPTION
    Maester does not collect the member attribute of the groups or the primaryGroupID of the
    users, and the privileged accounts need both. This reads them with the pack's own searches
    (Search-MtAnssiAdLdap for (objectClass=group) with member, read in ranges to its end, and
    Search-MtAnssiAdLdapUser), as the identity running Maester. For the privileged groups,
    Protected Users (Get-MtAnssiAdWalkRoot) and every group nested in them, it adds the members
    that only a search for memberOf finds (Expand-MtAnssiAdGroupMember).

    Returns Member, a hashtable from the distinguished name of each group to its members (an
    empty list for a group without members), and PrimaryGroup, a hashtable from the
    distinguished name of each user to its primaryGroupID ($null when it was not read), and
    NoMember, the groups returned without a member attribute for which memberOf found no member
    either: Active Directory leaves out an attribute the identity cannot read, so such a group is
    empty or unreadable. HiddenCount gives, for each group read by memberOf, the number of
    members it did not list. Keys ignore case.

    The result is kept for the run in a variable of the pack's module, with the
    ProtocolEvidence object it was read for. A later call with the same object (the same
    connection: Maester returns the same object while its categories stay cached) gets the kept
    result; any other object, as after Connect-Maester or Clear-MtADCache, reads again. A read
    that fails throws and keeps nothing.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Domain and Groups categories; its
    ProtocolEvidence gives the connection.

    .EXAMPLE
    $map = Read-MtAnssiAdGroupMemberMap -State $adState

    Returns the members of each group in $map.Member and the primary groups in
    $map.PrimaryGroup.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $State
    )

    $evidence = $State.ProtocolEvidence
    $cache = $script:MtAnssiAdMemberCache
    if ($null -ne $cache -and $null -ne $evidence -and
        [object]::ReferenceEquals($cache.Evidence, $evidence)) {
        Write-Verbose 'Group members and primary groups taken from this run.'
        return $cache.Data
    }

    $groups = @(Search-MtAnssiAdLdap -Evidence $evidence -Filter '(objectClass=group)' `
            -Attribute 'member')
    $users = @(Search-MtAnssiAdLdapUser -Evidence $evidence)

    $member = ConvertTo-MtAnssiAdGroupMemberTable -Row $groups
    $hidden = Expand-MtAnssiAdGroupMember -Evidence $evidence -MemberMap $member `
        -GroupDn @(Get-MtAnssiAdWalkRoot -State $State)
    $noMember = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@(Get-MtAnssiAdGroupWithoutMember -Row $groups -MemberMap $member),
        [System.StringComparer]::OrdinalIgnoreCase)
    $primaryGroup = @{}
    foreach ($row in $users) {
        if ($null -ne $row) { $primaryGroup[[string]$row.DistinguishedName] = $row.PrimaryGroupId }
    }

    $data = [pscustomobject]@{
        Member = $member; PrimaryGroup = $primaryGroup; NoMember = $noMember
        HiddenCount = $hidden
    }
    $script:MtAnssiAdMemberCache = [pscustomobject]@{ Evidence = $evidence; Data = $data }
    Write-Verbose "Read the members of $($member.Count) groups and $($primaryGroup.Count) users."
    return $data
}
