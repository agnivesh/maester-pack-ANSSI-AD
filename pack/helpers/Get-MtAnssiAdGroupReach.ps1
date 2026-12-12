function Get-MtAnssiAdGroupReach {
    <#
    .SYNOPSIS
    Finds every account a group reaches through its members, nested groups and primary groups.

    .DESCRIPTION
    Walks the group and the groups nested in it, without regard to case and once each, so a
    loop in the nesting ends. For each group it adds the accounts that are its members (Link
    Member) and the accounts whose primary group it is (Link PrimaryGroup).

    A member that is not in the index (an object of another domain or forest, such as a foreign
    security principal, or an object the collector did not return) and a group whose members
    were not read are returned as Unresolved: the accounts behind them are not known.

    .PARAMETER GroupDn
    The distinguished name of the group to start from.

    .PARAMETER MemberMap
    A hashtable from the distinguished name of each group to its members.

    .PARAMETER Index
    The index of Get-MtAnssiAdDirectoryIndex.

    .EXAMPLE
    Get-MtAnssiAdGroupReach -GroupDn $dn -MemberMap $map.Member -Index $index

    Returns Account (each with Entry and Link), Unresolved (distinguished names) and Group (the
    distinguished names of the groups walked).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [string] $GroupDn,

        [Parameter(Mandatory)]
        [hashtable] $MemberMap,

        [Parameter(Mandatory)]
        [hashtable] $Index
    )

    $visited = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    $pending = [System.Collections.Generic.Stack[string]]::new()
    $pending.Push($GroupDn)
    $account = [System.Collections.Generic.List[object]]::new()
    $unresolved = [System.Collections.Generic.List[string]]::new()

    while ($pending.Count -gt 0) {
        $current = $pending.Pop()
        if (-not $visited.Add($current)) { continue }
        if (-not $MemberMap.ContainsKey($current)) {
            $unresolved.Add($current)
            continue
        }
        foreach ($memberDn in $MemberMap[$current]) {
            $entry = $Index.ByDn[[string]$memberDn]
            if ($null -eq $entry) {
                $unresolved.Add([string]$memberDn)
            } elseif ($entry.Kind -eq 'Group') {
                $pending.Push([string]$memberDn)
            } else {
                $account.Add([pscustomobject]@{ Entry = $entry; Link = 'Member' })
            }
        }
        foreach ($entry in $Index.ByPrimaryGroup[[string]$Index.ByDn[$current].Sid]) {
            $account.Add([pscustomobject]@{ Entry = $entry; Link = 'PrimaryGroup' })
        }
    }

    return [pscustomobject]@{
        Account    = $account.ToArray()
        Unresolved = $unresolved.ToArray()
        Group      = [string[]]@($visited)
    }
}
