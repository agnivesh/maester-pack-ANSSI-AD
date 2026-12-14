function Add-MtAnssiAdUnseenDnsAdmins {
    <#
    .SYNOPSIS
    Adds DnsAdmins to the context of a check that did not have it.

    .DESCRIPTION
    Adds the group of Find-MtAnssiAdUnseenDnsAdmins to Principal and to the index and the members
    in Privileged, with the members that only their memberOf attribute shows
    (Expand-MtAnssiAdGroupMember) and the accounts whose primary group it, or a group nested in
    it that the run had not walked, is (Get-MtAnssiAdUnseenPrimaryGroup), so that it is judged
    like a group that Maester returned. The tables that the other checks of the run share are
    not changed. Returns the group in the form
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
    $entry = New-MtAnssiAdDirectoryEntry -Kind Group -Item $group -PrimaryGroup @{}
    $new = @($entry) + @($found.Keys | Where-Object {
            $_ -ne $dn -and -not $privileged.HiddenCount.ContainsKey($_) } |
            ForEach-Object { $privileged.Index.ByDn[$_] } | Where-Object { $_ })
    $primaryGroup = Get-MtAnssiAdUnseenPrimaryGroup -Context $Context -Entry $new

    $hidden = $privileged.HiddenCount.Clone()
    $noMember = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@($privileged.NoMember), [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($name in $found.Keys) {
        # A group that was walked before has its hidden members in the list by now.
        if (-not $hidden.ContainsKey($name)) { $hidden[$name] = $found[$name] }
        # The run took a group as empty before memberOf was searched for it.
        if (@($map[$name]).Count -gt 0) { $null = $noMember.Remove($name) }
    }
    # An account can also be in the group through its primary group alone.
    $isPrimary = $primaryGroup.Values -contains ([string]$sid -split '-')[-1]
    $null = if ($isPrimary) { $noMember.Remove($dn) }
    elseif (@($map[$dn]).Count -eq 0) { $noMember.Add($dn) }
    $privileged.MemberMap, $privileged.HiddenCount, $privileged.NoMember = $map, $hidden, $noMember
    $privileged.PrimaryGroup = $primaryGroup
    Add-MtAnssiAdDirectoryEntry -Index $privileged.Index -Entry $entry -DomainSid $Context.DomainSid
    $Context.Principal = @($Context.Principal) + $group
    return $group
}
