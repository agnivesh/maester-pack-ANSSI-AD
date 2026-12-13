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
    found, upwards (Read-MtAnssiAdRootParent), and compares the SID of each group named.

    Goes up only through a group of this domain that is known to be a security group
    (Get-MtAnssiAdGroupTokenState): a distribution group gives its members no right. A group that
    stands for ordinary accounts (Test-MtAnssiAdBroadSid) does not count either. A principal that
    is itself such a group is no member. Stops after 20 groups in a chain.

    $false proves nothing: the domain controller may not be a global catalog, memberOf may not be
    readable, the groups of the root domain are not followed, since a search here does not find
    them, and a domain local group of the root, such as Administrators, is never shown. Throws
    when a search fails.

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
    $index = $Context.Privileged.Index
    $seen = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    $next = @($Entry; $index.BySid["$($Context.DomainSid)-$($Entry.PrimaryGroupId)"])
    # The principal, then at most 20 groups.
    foreach ($step in 0..20) {
        $name = @($next | Where-Object {
                $_ -and ($_.Kind -ne 'Group' -or (Test-MtAnssiAdRootPathGroup -Entry $_)) } |
                ForEach-Object { [string]$_.Item.DistinguishedName } |
                Where-Object { $seen.Add($_) })
        if ($name.Count -eq 0) { return $false }
        Write-Verbose "Step $step up from $($Entry.Item.Name): $($name.Count) names."
        Read-MtAnssiAdRootParent -Context $Context -DistinguishedName $name
        $group = @($name | ForEach-Object { $Context.RootParent[$_] })
        if (@($group | Where-Object { $_.Sid -in $admin }).Count -gt 0) { return $true }
        $next = @($group | ForEach-Object { $index.ByDn[$_.DistinguishedName] })
    }
    return $false
}
