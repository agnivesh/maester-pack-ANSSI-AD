function Get-MtAnssiAdTrustCandidate {
    <#
    .SYNOPSIS
    Names the members of privileged groups that a SID that was not collected may stand for.

    .DESCRIPTION
    A SID of the domain may be a member in the domain that was not collected, or one whose SID was
    not read, or an account whose SID and primary group were not read. A SID of another domain may
    be, or belong to, a member there. Any SID may be a foreign security principal of that very
    SID.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .PARAMETER Sid
    The SID.

    .EXAMPLE
    Get-MtAnssiAdTrustCandidate -Context $context -Sid 'S-1-5-21-7-8-9-1105'

    Returns the names, or nothing.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [object] $Context,

        [Parameter(Mandatory)]
        [string] $Sid
    )

    $gap = $Context.TrustGap
    $name = @($gap.Foreign -eq $Sid)
    if ($Sid.StartsWith("$($Context.DomainSid)-")) {
        $name += $gap.Inside + $gap.NoSid + $gap.NoPrimary
    } elseif ($Sid -like 'S-1-5-21-*') {
        $name += $gap.Outside + @($gap.Foreign -like 'S-1-5-21-*')
    }
    $name | Select-Object -Unique
}

function Get-MtAnssiAdTrustedReach {
    <#
    .SYNOPSIS
    Walks the privileged groups without the nested groups that stand for ordinary accounts.

    .DESCRIPTION
    When Domain Users or Authenticated Users is nested in a privileged group, every ordinary
    account is privileged by ANSSI's definition, but its rights on sensitive objects are no more
    expected than before. The walk stops at such a group (Test-MtAnssiAdBroadSid), so an account
    is reached only by a path without one. The Guest account is left out in the same way.

    Returns Sid (of the accounts and groups reached), Group (the distinguished names of the
    groups reached), NoSid (the names of the accounts and groups reached whose SID was not
    read), Unresolved (the names that could not be followed) and Broad (the nested
    groups of ordinary accounts, each with Sid and Group, the privileged group it is in).

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .EXAMPLE
    Get-MtAnssiAdTrustedReach -Privileged $privileged

    Returns the SIDs in Sid.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $Privileged
    )

    $index = $Privileged.Index
    $map = Get-MtAnssiAdNarrowMemberMap -Privileged $Privileged
    $walk = foreach ($sid in Get-MtAnssiAdPrivilegedGroupSid -DomainSid $Privileged.DomainSid) {
        $root = $index.BySid[$sid]
        if ($root.Kind -ne 'Group') { continue }
        $reach = Get-MtAnssiAdGroupReach -GroupDn ([string]$root.Item.DistinguishedName) `
            -MemberMap $map -Index $index
        $guest = @($reach.Account.Entry | Where-Object { Test-MtAnssiAdBroadSid -Sid $_.Sid } |
                ForEach-Object { [string]$_.Item.DistinguishedName })
        $stop = foreach ($item in Resolve-MtAnssiAdSid -Lookup @{} `
                -DistinguishedName ($reach.Unresolved + $guest)) {
            [pscustomobject]@{
                Dn  = $item.DistinguishedName; Group = [string]$root.Item.Name
                Sid = "$($item.Sid)$($index.ByDn[$item.DistinguishedName].Sid)"
            }
        }
        [pscustomobject]@{ Entry = $reach.Account.Entry; Group = $reach.Group; Stop = $stop }
    }

    $broad, $open = @($walk.Stop | Where-Object { $_ }).Where({
            Test-MtAnssiAdBroadSid -Sid $_.Sid }, 'Split')
    $group = @($walk.Group | Sort-Object -Unique | Where-Object { $_ -notin $broad.Dn })
    $entry = @($walk.Entry) + @($group | ForEach-Object { $index.ByDn[$_] })
    $noSid = @($entry | Where-Object { $_ -and -not $_.Sid })
    return [pscustomobject]@{
        Sid        = [string[]]@($entry.Sid | Sort-Object -Unique |
                Where-Object { $_ -and -not (Test-MtAnssiAdBroadSid -Sid $_) })
        Group      = [string[]]$group
        NoSid      = [string[]]@($noSid | ForEach-Object { $_.Item.Name } | Sort-Object -Unique)
        Unresolved = [string[]]@($open | ForEach-Object { $_.Dn } | Sort-Object -Unique)
        Broad      = @($broad)
    }
}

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

function Get-MtAnssiAdTrustFact {
    <#
    .SYNOPSIS
    Gathers who is in the privileged groups and what is not known about it.

    .DESCRIPTION
    Completes the index with what only the pack reads (Add-MtAnssiAdPackReadGroup), walks the
    privileged groups (Get-MtAnssiAdTrustedReach) and sorts the gaps (Get-MtAnssiAdTrustGap).
    Returns Reach, Gap and Reason, the sentence to skip with when a search failed.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .PARAMETER DomainDn
    The distinguished name of the domain root.

    .EXAMPLE
    Get-MtAnssiAdTrustFact -Privileged $privileged -State $adState -DomainDn 'DC=contoso,DC=com'

    Returns the three properties.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Privileged,
        [Parameter(Mandatory)] [object] $State,
        [Parameter(Mandatory)] [string] $DomainDn
    )

    $result = [pscustomobject]@{ Reason = $null; Reach = $null; Gap = $null }
    try {
        Add-MtAnssiAdPackReadGroup -Privileged $Privileged -Evidence $State.ProtocolEvidence
        $result.Reach = Get-MtAnssiAdTrustedReach -Privileged $Privileged
        $result.Gap = Get-MtAnssiAdTrustGap -Privileged $Privileged -Reach $result.Reach `
            -Domain $State.Domain -DomainDn $DomainDn -Evidence $State.ProtocolEvidence
    } catch {
        $reader = Get-MtAnssiAdReadContext -State $State
        $result.Reason = (Format-MtAnssiAdReadFailure -ErrorRecord $_ `
                -Subject 'The groups that Maester did not return in full' `
                -SafeIdentity $reader.SafeIdentity) + $reader.CredentialNote
    }
    return $result
}
