function Get-MtAnssiAdApplicationPartition {
    <#
    .SYNOPSIS
    Lists the application partitions of the forest from its crossRef objects.

    .DESCRIPTION
    Follows Microsoft's "Enumerating Application Directory Partitions in a Forest": a crossRef
    whose systemFlags has FLAG_CR_NTDS_NC (1) and not FLAG_CR_NTDS_DOMAIN (2) stands for an
    application partition, or for the configuration or schema partition, which are left out by
    their nCName. A crossRef whose Enabled attribute is FALSE is left out too: it is not in use.

    Returns the nCNames in Name, those of the application partitions, and Untyped, those of the
    crossRefs returned without a numeric systemFlags, whose type is unknown: it can be unset on a
    crossRef that an administrator added for a partition outside the forest (Microsoft,
    "Referrals"). Unread holds the distinguished names of the crossRefs returned without their
    nCName, a mandatory attribute that the identity then cannot read.

    .PARAMETER CrossRef
    The crossRef objects as Search-MtAnssiAdLdap returns them, with nCName, systemFlags
    and Enabled.

    .PARAMETER Exclude
    The naming contexts to leave out: configuration, schema, the domain and the forest root.

    .EXAMPLE
    Get-MtAnssiAdApplicationPartition -CrossRef $rows -Exclude $knownNc

    Returns, for example, DC=ForestDnsZones,DC=contoso,DC=com in Name.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $CrossRef,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]] $Exclude
    )

    $partition = [System.Collections.Generic.List[string]]::new()
    $untyped = [System.Collections.Generic.List[string]]::new()
    $unread = [System.Collections.Generic.List[string]]::new()
    foreach ($row in $CrossRef) {
        if ([string]@($row.Attribute['Enabled'])[0] -eq 'FALSE') { continue }
        $name = [string]@($row.Attribute['nCName'])[0]
        $flag = [string]@($row.Attribute['systemFlags'])[0]
        if (-not $name) { $unread.Add([string]$row.DistinguishedName) }
        if (-not $name -or $Exclude -contains $name) { continue }
        if ($flag -notmatch '^-?\d+$') {
            $untyped.Add($name)
        } elseif (([long]$flag -band 3) -eq 1) {
            $partition.Add($name)
        }
    }
    return [pscustomobject]@{
        Name = $partition.ToArray(); Untyped = $untyped.ToArray(); Unread = $unread.ToArray()
    }
}
