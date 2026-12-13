function Get-MtAnssiAdDnsAdminsMember {
    <#
    .SYNOPSIS
    Lists the members of DnsAdmins that are not privileged accounts.

    .DESCRIPTION
    The DNS service creates the group and it has no fixed RID, so it is found by its account
    name, which is not translated. Its members are followed through nested groups and primary
    groups, with the members that only their memberOf attribute shows
    (Read-MtAnssiAdGroupMemberMap).

    When Maester returned no such group, the pack looks for one that hides its class
    (Find-MtAnssiAdUnseenDnsAdmins); Gap then names it, or says that the search failed.

    Returns Sid and DistinguishedName of the group (empty when it was not found),
    Member, Gap and Note. Member has one row per member that is not in the trusted set, with
    Member (its distinguished name), Sid, Uncertain and Why (Get-MtAnssiAdCollectedGroupMember,
    Get-MtAnssiAdUncollectedGroupMember). In a child domain, the trusted set is completed with
    the administrators of the forest root (Add-MtAnssiAdRootTrustee). A nested group that
    stands for ordinary accounts, such as Domain Users, has one row, and its members have none.
    Gap is a sentence for the result when members may be missing. Note names the groups without
    members that were taken as empty.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .EXAMPLE
    $dnsAdmins = Get-MtAnssiAdDnsAdminsMember -Context $context

    Returns the members in $dnsAdmins.Member.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $Context
    )

    $result = [pscustomobject]@{
        Sid = ''; DistinguishedName = ''; Member = @(); Gap = ''; Note = '' }
    $index = $Context.Privileged.Index
    $group = @($Context.Principal | Where-Object {
            $_.SamAccountName -eq 'DnsAdmins' -and
            $index.ByDn[[string]$_.DistinguishedName].Kind -eq 'Group' })[0]
    if ($null -eq $group) {
        $unseen = Find-MtAnssiAdUnseenDnsAdmins -Context $Context
        $group, $result.Gap = $unseen.Group, $unseen.Gap
        if ($null -eq $group) { return $result }
    }

    $result.DistinguishedName = [string]$group.DistinguishedName
    # The pack may have read a SID that Maester could not.
    $result.Sid = [string]$index.ByDn[$result.DistinguishedName].Sid
    $reach = Get-MtAnssiAdGroupReach -GroupDn $result.DistinguishedName -Index $index `
        -MemberMap (Get-MtAnssiAdNarrowMemberMap -Privileged $Context.Privileged)
    Add-MtAnssiAdRootTrustee -Context $Context `
        -Sid @($reach.Account | ForEach-Object { $_.Entry.Sid } | Where-Object { $_ })
    $known = foreach ($entry in $reach.Account.Entry) {
        Get-MtAnssiAdCollectedGroupMember -Context $Context -Entry $entry
    }
    $broad = foreach ($dn in $reach.Group) {
        $sid = [string]$index.ByDn[$dn].Sid
        if (Test-MtAnssiAdBroadSid -Sid $sid) {
            [pscustomobject]@{ Member = [string]$dn; Sid = $sid; Uncertain = $false }
        }
    }
    $walk = [pscustomobject]@{
        Index = $index; PrimaryGroup = $Context.Privileged.PrimaryGroup
        Group = @($reach.Group | Where-Object { $_ -notin $broad.Member })
        DomainSid = $Context.DomainSid
    }
    $outside = @($reach.Unresolved | Where-Object { $_ -notin $broad.Member }) +
    @(Get-MtAnssiAdUncollectedMember -Result $walk | ForEach-Object { $_.DistinguishedName })
    $other = Get-MtAnssiAdUncollectedGroupMember -DistinguishedName $outside `
        -TrustedSid $Context.TrustedSid
    $result.Member = @(@($broad) + @($known) + @($other) | Where-Object { $_ } |
            Sort-Object -Property Member -Unique)
    $gap = Format-MtAnssiAdDnsAdminsGap -Privileged $Context.Privileged -Group $reach.Group
    $result.Gap = "$($result.Gap) $gap".Trim()
    if ($Context.Privileged.NoMember.Contains($result.DistinguishedName)) {
        $result.Note = 'DnsAdmins returned no member and was taken as empty, as it is by ' +
        'default: a restriction on reading its members would go unnoticed.'
    }
    $nested = Format-MtAnssiAdEmptyNestedNote -Privileged $Context.Privileged `
        -Group $reach.Group -Root $result.DistinguishedName
    $result.Note = "$($result.Note) $nested".Trim()
    return $result
}
