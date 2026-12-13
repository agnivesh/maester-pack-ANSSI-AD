function Read-MtAnssiAdRootParent {
    <#
    .SYNOPSIS
    Reads once the groups that each account or group names in memberOf, with their SIDs.

    .DESCRIPTION
    Keeps the answer for each name in RootParent of the context, a hashtable from the
    distinguished name to the list of groups (Search-MtAnssiAdDnReference), so that a group shared
    by many accounts is read once. Names already there are not searched again. An object that the
    search does not return gets an empty list. Up to 100 names go in one search. Throws when a
    search fails.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext. Its RootParent is changed.

    .PARAMETER DistinguishedName
    The names of the accounts and groups.

    .EXAMPLE
    Read-MtAnssiAdRootParent -Context $context -DistinguishedName $names

    Completes $context.RootParent.
    #>
    [CmdletBinding()]
    [OutputType([void])]
    param(
        [Parameter(Mandatory)] [object] $Context,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [AllowEmptyString()]
        [string[]] $DistinguishedName
    )

    $parent = $Context.RootParent
    $name = @($DistinguishedName | Sort-Object -Unique |
            Where-Object { $_ -and -not $parent.ContainsKey($_) })
    for ($start = 0; $start -lt $name.Count; $start += 100) {
        $batch = $name[$start..([Math]::Min($start + 100, $name.Count) - 1)]
        $term = $batch | ForEach-Object {
            "(distinguishedName=$(ConvertTo-MtAnssiAdLdapFilterValue -Value $_))" }
        $rows = @(Search-MtAnssiAdDnReference -Evidence $Context.Evidence -Attribute 'memberOf' `
                -Filter "(|$(-join $term))")
        foreach ($dn in $batch) { $parent[$dn] = @() }
        foreach ($row in $rows) { $parent[$row.DistinguishedName] = @($row.Reference) }
    }
}
