function Get-MtAnssiAdSystemGroupMember {
    <#
    .SYNOPSIS
    Finds who is in a group that may be Key Admins or Enterprise Key Admins.

    .DESCRIPTION
    These two groups do not exist in older domains, so nothing can be said when neither shows
    up. But when one is not found by its SID and a group made by Windows was returned without
    its SID, this group may be the one. A group counts as made by Windows when its
    isCriticalSystemObject attribute is true, which only the system can set, or when it has the
    default account name of one of the two. An ordinary group that hides its SID does not count:
    its owner could otherwise cast doubt on any account by adding it.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount, after Add-MtAnssiAdPackReadGroup.

    .EXAMPLE
    Get-MtAnssiAdSystemGroupMember -Privileged $privileged

    Returns Name, a hashtable from the SID of each member to the name of the group, and
    Unresolved, the distinguished names of the members that were not collected or have no SID.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $Privileged
    )

    $found = [pscustomobject]@{ Name = @{}; Unresolved = @() }
    $index = $Privileged.Index
    $absent = @(526, 527 | Where-Object { -not $index.BySid["$($Privileged.DomainSid)-$_"] })
    if ($absent.Count -eq 0) { return $found }
    $group = @($index.NoSidGroup | Where-Object { -not $_.Sid -and
            ($_.Item.IsCriticalSystemObject -eq $true -or
            $_.Item.SamAccountName -in 'Key Admins', 'Enterprise Key Admins') })
    if ($group.Count -eq 0) { return $found }

    $map = Get-MtAnssiAdNarrowMemberMap -Privileged $Privileged
    foreach ($item in $group) {
        $reach = Get-MtAnssiAdGroupReach -GroupDn ([string]$item.Item.DistinguishedName) `
            -MemberMap $map -Index $index
        $member = @($reach.Account.Entry) + @($reach.Group | ForEach-Object { $index.ByDn[$_] })
        $named, $bare = @($member | Where-Object { $_ -and $_ -ne $item }).Where({
                $_.Sid }, 'Split')
        foreach ($entry in $named) { $found.Name[$entry.Sid] = [string]$item.Item.Name }
        $found.Unresolved += @($bare | ForEach-Object { [string]$_.Item.DistinguishedName }) +
        @($reach.Unresolved | Where-Object { -not $index.ByDn[$_] })
    }
    return $found
}
