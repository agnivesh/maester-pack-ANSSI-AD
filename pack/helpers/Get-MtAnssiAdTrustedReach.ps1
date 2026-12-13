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
