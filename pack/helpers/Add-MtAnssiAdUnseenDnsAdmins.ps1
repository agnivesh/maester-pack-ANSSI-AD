function Add-MtAnssiAdUnseenDnsAdmins {
    <#
    .SYNOPSIS
    Adds DnsAdmins to the context of a check that did not have it.

    .DESCRIPTION
    Adds the group of Find-MtAnssiAdUnseenDnsAdmins to Principal and to the index and the members
    in Privileged, with the members that only their memberOf attribute shows
    (Expand-MtAnssiAdGroupMember), so that it is judged like a group that Maester returned. The
    members that the other checks of the run share are not changed. Returns the group in the form
    of Maester's groups. Throws, and changes nothing, when a search fails.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .PARAMETER Row
    The row of the search, with member and objectSid.

    .EXAMPLE
    $group = Add-MtAnssiAdUnseenDnsAdmins -Context $context -Row $row

    Returns the group.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
        'PSUseSingularNouns', '', Justification = 'DnsAdmins is the name of one group.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $Context,

        [Parameter(Mandatory)]
        [object] $Row
    )

    $dn = [string]$row.DistinguishedName
    $sid = ConvertFrom-MtAnssiAdSidValue -Value @($row.Attribute['objectSid'])[0]
    $group = [pscustomobject]@{
        DistinguishedName = $dn; Name = 'DnsAdmins'; SamAccountName = 'DnsAdmins'
        Sid = [pscustomobject]@{ Value = [string]$sid }; IsCriticalSystemObject = $null
    }

    $privileged = $Context.Privileged
    $map = $privileged.MemberMap.Clone()
    $map[$dn] = @($row.Attribute['member'] | Where-Object { $_ })
    $found = Expand-MtAnssiAdGroupMember -Evidence $Context.Evidence -MemberMap $map -GroupDn $dn
    $hidden = $privileged.HiddenCount.Clone()
    foreach ($name in $found.Keys) {
        # A group that was walked before has its hidden members in the list by now.
        if (-not $hidden.ContainsKey($name)) { $hidden[$name] = $found[$name] }
    }
    $noMember = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@($privileged.NoMember), [System.StringComparer]::OrdinalIgnoreCase)
    # The run may have taken the group as empty before memberOf was searched for it.
    $null = $noMember.Remove($dn)
    if (@($map[$dn]).Count -eq 0) { $null = $noMember.Add($dn) }
    $privileged.MemberMap, $privileged.HiddenCount, $privileged.NoMember = $map, $hidden, $noMember

    $entry = New-MtAnssiAdDirectoryEntry -Kind Group -Item $group -PrimaryGroup @{}
    Add-MtAnssiAdDirectoryEntry -Index $privileged.Index -Entry $entry -DomainSid $Context.DomainSid
    $Context.Principal = @($Context.Principal) + $group
    return $group
}
