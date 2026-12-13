function Get-MtAnssiAdOwnMembership {
    <#
    .SYNOPSIS
    Reads which groups a principal is in from its own side, up through its groups.

    .DESCRIPTION
    Reads the memberOf attribute of the principal, then of the groups it names and of its primary
    group, until no new group appears. Returns Group, the distinguished names, Known and Shown.

    Known is true when the primary group of an account, and every group found on the way up, is in
    the index with its SID: only then is it sure which groups these are.

    Shown is true when the memberOf of the principal itself returned at least one group. Active
    Directory returns an attribute that the identity cannot read as if it had no value (MS-ADTS
    3.1.1.4.3), so an empty one proves nothing. A group above whose memberOf is empty is taken as
    being in no other group.

    .PARAMETER Entry
    The entry of the principal in the index of Get-MtAnssiAdDirectoryIndex.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .EXAMPLE
    (Get-MtAnssiAdOwnMembership -Entry $entry -Context $context).Group

    Returns the names of the groups.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $Entry,

        [Parameter(Mandatory)]
        [object] $Context
    )

    $seen = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    $own = [string]$Entry.Item.DistinguishedName
    $index = $Context.Privileged.Index
    $primary = $index.BySid["$($Context.DomainSid)-$($Entry.PrimaryGroupId)"]
    $isShown = $false
    $next = @(@($own, [string]$primary.Item.DistinguishedName) | Where-Object { $_ })
    while ($next.Count -gt 0) {
        $found = foreach ($row in Search-MtAnssiAdLdapByDn -Evidence $Context.Evidence `
                -DistinguishedName $next -Attribute 'memberOf') {
            $parent = @($row.Attribute['memberOf'] | Where-Object { $_ })
            if ($row.DistinguishedName -eq $own -and $parent.Count -gt 0) { $isShown = $true }
            $parent
        }
        $next = @($found | Where-Object { $_ -and $seen.Add($_) })
    }
    $unknown = @($seen | Where-Object { -not $index.ByDn[$_].Sid })
    $isKnown = $unknown.Count -eq 0 -and ($primary -or $Entry.Kind -eq 'Group')
    return [pscustomobject]@{
        Known = [bool]$isKnown; Shown = $isShown; Group = [string[]]@($seen) }
}
