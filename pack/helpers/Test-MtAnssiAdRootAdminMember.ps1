function Test-MtAnssiAdRootAdminMember {
    <#
    .SYNOPSIS
    Tells whether an account or group of a child domain is in an administrator group of the root.

    .DESCRIPTION
    Schema Admins (518), Enterprise Admins (519) and Enterprise Key Admins (527) of the forest
    root can hold accounts and groups of every domain of the forest. Their members cannot be read
    in a child domain, but the memberOf attribute of a member there names them when the domain
    controller is a global catalog (Microsoft, "User Security Attributes": it then shows all
    universal groups). Reads memberOf of the principal, of its primary group and of the groups
    found, upwards, with the SID of each group (Search-MtAnssiAdDnReference), and compares the
    SIDs. A path through a group that stands for ordinary accounts (Test-MtAnssiAdBroadSid) does
    not count.

    $false proves nothing: the domain controller may not be a global catalog, memberOf may not be
    readable, and a domain local group of the root, such as Administrators, is never shown.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .PARAMETER Entry
    The entry of the principal in the index of Get-MtAnssiAdDirectoryIndex.

    .EXAMPLE
    Test-MtAnssiAdRootAdminMember -Context $context -Entry $entry

    Returns $true for a member of Enterprise Admins of the forest root.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [object] $Context,
        [Parameter(Mandatory)] [object] $Entry
    )

    $admin = 518, 519, 527 | ForEach-Object { "$($Context.ForestRootSid)-$_" }
    $seen = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    $next = @([string]$Entry.Item.DistinguishedName)
    $primarySid = "$($Context.DomainSid)-$($Entry.PrimaryGroupId)"
    if (-not (Test-MtAnssiAdBroadSid -Sid $primarySid)) {
        $next += [string]$Context.Privileged.Index.BySid[$primarySid].Item.DistinguishedName
    }
    $next = @($next | Where-Object { $_ -and $seen.Add($_) })
    while ($next.Count -gt 0) {
        $group = for ($start = 0; $start -lt $next.Count; $start += 100) {
            $end = [Math]::Min($start + 100, $next.Count) - 1
            $term = $next[$start..$end] | ForEach-Object {
                "(distinguishedName=$(ConvertTo-MtAnssiAdLdapFilterValue -Value $_))" }
            (Search-MtAnssiAdDnReference -Evidence $Context.Evidence -Attribute 'memberOf' `
                -Filter "(|$(-join $term))").Reference
        }
        if (@($group | Where-Object { $_.Sid -in $admin }).Count -gt 0) { return $true }
        $next = @($group | Where-Object { $_ -and -not (Test-MtAnssiAdBroadSid -Sid $_.Sid) } |
                ForEach-Object { $_.DistinguishedName } | Where-Object { $seen.Add($_) })
    }
    return $false
}
