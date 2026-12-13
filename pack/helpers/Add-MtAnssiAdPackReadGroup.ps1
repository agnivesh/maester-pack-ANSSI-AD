function Add-MtAnssiAdPackReadGroup {
    <#
    .SYNOPSIS
    Completes the index with the groups and group SIDs that only the pack could read.

    .DESCRIPTION
    Maester and the pack can read as different identities. A group that the member map holds but
    that Maester did not return gets an entry, so that a walk goes through it, and a group that
    Maester returned without its SID gets the one that the pack reads. An entry stays without a
    SID, and in NoSidGroup, when neither could read it. Searches only when there is such a group,
    and throws when the search fails.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount. Its Index is changed.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .EXAMPLE
    Add-MtAnssiAdPackReadGroup -Privileged $privileged -Evidence $adState.ProtocolEvidence

    Adds the entries to $privileged.Index.
    #>
    [CmdletBinding()]
    [OutputType([void])]
    param(
        [Parameter(Mandatory)]
        [object] $Privileged,

        [Parameter(Mandatory)] [AllowNull()]
        [object] $Evidence
    )

    $index = $Privileged.Index
    $unseen = @($Privileged.MemberMap.Keys | Where-Object { -not $index.ByDn.ContainsKey($_) })
    foreach ($dn in $unseen) {
        $name = Get-MtAnssiAdRdnValue -DistinguishedName $dn
        $index.ByDn[$dn] = [pscustomobject]@{
            Kind = 'Group'; Sid = ''; PrimaryGroupId = $null
            Item = [pscustomobject]@{
                DistinguishedName = $dn; Name = $name; Sid = $null
                SamAccountName = ''; IsCriticalSystemObject = $null
            }
        }
        $index.NoSidGroup.Add($index.ByDn[$dn])
    }
    $open = @($Privileged.MemberMap.Keys | Where-Object { -not $index.ByDn[$_].Sid })
    if ($open.Count -eq 0) { return }

    foreach ($row in Search-MtAnssiAdLdapByDn -Evidence $Evidence -DistinguishedName $open `
            -Attribute 'sAMAccountName', 'isCriticalSystemObject' -BinaryAttribute 'objectSid') {
        $entry = $index.ByDn[$row.DistinguishedName]
        if ($row.DistinguishedName -in $unseen) {
            $entry.Item.SamAccountName = [string]@($row.Attribute['sAMAccountName'])[0]
            $entry.Item.IsCriticalSystemObject =
            [string]@($row.Attribute['isCriticalSystemObject'])[0] -eq 'TRUE'
        }
        $sid = ConvertFrom-MtAnssiAdSidValue -Value @($row.Attribute['objectSid'])[0]
        if (-not $sid) { continue }
        $entry.Sid = $sid
        $index.BySid[$sid] = $entry
    }
}
