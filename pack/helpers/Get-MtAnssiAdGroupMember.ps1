function Get-MtAnssiAdGroupMember {
    <#
    .SYNOPSIS
    Reads the direct members of a group of the domain found by its SID, with the SID of each.

    .DESCRIPTION
    The names of the groups that Windows creates are translated in localized installations, so
    the group is found by its objectSid. Two searches run with Search-MtAnssiAdLdap under the
    domain naming context of Maester's connection, as the identity running Maester:

    1. (&(objectClass=group)(objectSid=<SID>)): the group and its member values (read in ranges
       to the end).
    2. (memberOf=<group DN>): the objectSid of each member held in the domain, including the
       foreign security principals that stand for Everyone, Anonymous Logon or Authenticated
       Users. It always runs.

    Active Directory returns an attribute the identity cannot read as if it did not exist
    (MS-ADTS 3.1.1.4.3), so a group whose member attribute is hidden looks empty. The members
    are therefore the member values of the group and, in addition, every object the second
    search returns (memberOf is read on each member, not on the group). This finds members held
    in the domain when only the member attribute of the group is hidden; a deny on the Membership
    property set, which holds both attributes, hides both, and the group then looks empty.

    Returns $null when no group has the SID. Otherwise returns DistinguishedName, HiddenCount (the
    number of members that only the second search found: above 0, the group does not list every
    member to the identity, and others may be missing) and Member: one object per member with
    DistinguishedName, Sid and IsInDomain. Sid is $null when the second search did not return the
    member: a member of another domain of the forest, or an object the identity cannot read.
    IsInDomain tells whether the member's DN is in the domain naming context (its DC= components,
    read by Get-MtAnssiAdDnDomain, name the same domain). Throws when a search fails, so a caller
    never works on part of the members.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .PARAMETER Sid
    The SID of the group, for example S-1-5-32-554.

    .EXAMPLE
    Get-MtAnssiAdGroupMember -Evidence $adState.ProtocolEvidence -Sid 'S-1-5-32-554'

    Returns the Pre-Windows 2000 Compatible Access group and its members.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $Evidence,

        [Parameter(Mandatory)]
        [string] $Sid
    )

    $groupFilter = "(&(objectClass=group)(objectSid=$(ConvertTo-MtAnssiAdSidFilter -Sid $Sid)))"
    $group = @(Search-MtAnssiAdLdap -Evidence $Evidence -Filter $groupFilter `
            -Attribute @('member', 'groupType') -BinaryAttribute 'objectSid') |
        Select-Object -First 1
    if ($null -eq $group) {
        Write-Verbose "No group has the SID $Sid."
        return $null
    }

    $dnFilter = ConvertTo-MtAnssiAdLdapFilterValue -Value $group.DistinguishedName
    $rows = Search-MtAnssiAdLdap -Evidence $Evidence -Filter "(memberOf=$dnFilter)" `
        -Attribute @('objectClass', 'groupType') -BinaryAttribute 'objectSid'
    $sidByDn = @{}
    $objectClassByDn = @{}
    $groupTypeByDn = @{}
    foreach ($row in $rows) {
        $bytes = @($row.Attribute['objectSid'])[0]
        $sidByDn[$row.DistinguishedName] = ConvertFrom-MtAnssiAdSidByte -Byte $bytes
        $objectClassByDn[$row.DistinguishedName] = $row.Attribute['objectClass']
        $groupTypeByDn[$row.DistinguishedName] = @($row.Attribute['groupType'])[0]
    }
    $union = Merge-MtAnssiAdGroupMember -Listed $group.Attribute['member'] `
        -Found @($rows | ForEach-Object { $_.DistinguishedName })
    Write-Verbose "Group ${Sid}: memberOf found $($union.HiddenCount) members it does not list."

    $domain = Get-MtAnssiAdDnDomain -DistinguishedName ([string]$Evidence.DefaultNamingContext)
    $member = foreach ($dn in $union.Member) {
        [pscustomobject]@{
            DistinguishedName = [string]$dn
            Sid               = $sidByDn[[string]$dn]
            IsInDomain        = $domain -eq (Get-MtAnssiAdDnDomain -DistinguishedName $dn)
            ObjectClass       = $objectClassByDn[[string]$dn]
            GroupType         = $groupTypeByDn[[string]$dn]
        }
    }
    $withSid = @($member | Where-Object { $null -ne $_.Sid }).Count
    Write-Verbose "Group $Sid has $($union.Member.Count) members, $withSid read with a SID."
    return [pscustomobject]@{
        DistinguishedName = $group.DistinguishedName
        GroupType         = @($group.Attribute['groupType'])[0]
        HiddenCount       = $union.HiddenCount
        Member            = @($member)
    }
}
