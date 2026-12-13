function Get-MtAnssiAdTrustGap {
    <#
    .SYNOPSIS
    Sorts what is not known about the members of the privileged groups by whom it concerns.

    .DESCRIPTION
    Returns names for the reasons of Get-MtAnssiAdTrusteeDoubt:

    - Open: privileged groups, or groups nested in them, whose member list is not known at all:
      any account may be a member.
    - Hiding: such groups that list some members but hide others, as a search for memberOf shows.
    - NoSid: accounts and groups in a privileged group whose SID was not read.
    - Inside: members in the domain that were not collected, those of such a group made by
      Windows included.
    - Blind: those of Inside that may be groups (Get-MtAnssiAdBlindMember).
    - NoPrimary: accounts without a known SID whose primary group was not read either. An account
      whose SID alone was not read is left out: it is known not to be in a privileged group.
    - System: from a SID to the group made by Windows that holds it and may be privileged
      (Get-MtAnssiAdSystemGroupMember).
    - Outside: members in other domains.
    - Foreign: the SIDs of the members that are foreign security principals.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER Reach
    The result of Get-MtAnssiAdTrustedReach.

    .PARAMETER Domain
    The domain, as collected for the Domain category.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .PARAMETER DomainDn
    The distinguished name of the domain root.

    .EXAMPLE
    Get-MtAnssiAdTrustGap -Privileged $p -Reach $reach -Domain $adState.Domain -DomainDn $dn `
        -Evidence $adState.ProtocolEvidence

    Returns the lists.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Privileged,
        [Parameter(Mandatory)] [object] $Reach,
        [Parameter(Mandatory)] [object] $Domain,
        [Parameter(Mandatory)] [AllowNull()] [object] $Evidence,
        [Parameter(Mandatory)] [string] $DomainDn
    )

    $index = $Privileged.Index
    $walk = [pscustomobject]@{
        Index = $index; PrimaryGroup = $Privileged.PrimaryGroup; Group = $Reach.Group
        DomainSid = $Privileged.DomainSid
    }
    $unread = @(Get-MtAnssiAdUnreadCoreGroup -Result $Privileged | ForEach-Object { $_.Group })
    $group, $member = $Reach.Unresolved.Where({ $index.ByDn.ContainsKey($_) }, 'Split')
    $member = @($member) +
    @(Get-MtAnssiAdUncollectedMember -Result $walk | ForEach-Object { $_.DistinguishedName })
    $system = Get-MtAnssiAdSystemGroupMember -Privileged $Privileged
    $member += $system.Unresolved
    $inside, $outside, $foreign = @(), @(), @()
    foreach ($item in Resolve-MtAnssiAdSid -DistinguishedName $member -Lookup @{}) {
        if ($item.Sid) {
            $foreign += $item.Sid
        } elseif (Test-MtAnssiAdDnInDomain -DistinguishedName $item.DistinguishedName `
                -DomainDn $DomainDn) {
            $inside += $item.DistinguishedName
        } else {
            $outside += $item.DistinguishedName
        }
    }
    $hidden = @($Privileged.PrimaryGroup.Keys | Where-Object {
            $null -eq $Privileged.PrimaryGroup[$_] -and -not $index.ByDn.ContainsKey($_) }) +
    @($index.UnknownPrimaryGroup | Where-Object { -not $_.Sid } | ForEach-Object { $_.Item.Name })
    return [pscustomobject]@{
        Open    = [string[]]@(@($group | ForEach-Object { $index.ByDn[$_].Item.Name }) + $unread +
            @(Get-MtAnssiAdAbsentPrivilegedGroup -Result $Privileged -Domain $Domain))
        Hiding  = [string[]]@($Reach.Group | Where-Object { $Privileged.HiddenCount[$_] -gt 0 } |
                ForEach-Object { $index.ByDn[$_].Item.Name })
        NoSid   = $Reach.NoSid
        Inside  = [string[]]$inside
        Blind   = [string[]]@(Get-MtAnssiAdBlindMember -DistinguishedName $inside `
                -Privileged $Privileged -Evidence $Evidence)
        NoPrimary = [string[]]$hidden
        System  = $system.Name
        Outside = [string[]]$outside
        Foreign = [string[]]$foreign
    }
}
