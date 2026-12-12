function Get-MtAnssiAdApplicationPartition {
    <#
    .SYNOPSIS
    Lists the application partitions of the forest from its crossRef objects.

    .DESCRIPTION
    Follows Microsoft's "Enumerating Application Directory Partitions in a Forest": a crossRef
    whose systemFlags has FLAG_CR_NTDS_NC (1) and not FLAG_CR_NTDS_DOMAIN (2) stands for an
    application partition, or for the configuration or schema partition, which are left out by
    their nCName. A crossRef whose Enabled attribute is FALSE is left out too: it is not in use.

    Returns Name, the nCName of each application partition, and Unread, the distinguished names
    of the crossRefs returned without their nCName or a numeric systemFlags (the identity may
    lack read access), which cannot be told apart.

    .PARAMETER CrossRef
    The crossRef objects as Search-MtAnssiAdLdap returns them, with nCName, systemFlags
    and Enabled.

    .PARAMETER Exclude
    The configuration and schema naming contexts.

    .EXAMPLE
    Get-MtAnssiAdApplicationPartition -CrossRef $rows -Exclude $configNc, $schemaNc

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
    $unread = [System.Collections.Generic.List[string]]::new()
    foreach ($row in $CrossRef) {
        if ([string]@($row.Attribute['Enabled'])[0] -eq 'FALSE') { continue }
        $name = [string]@($row.Attribute['nCName'])[0]
        $flag = [string]@($row.Attribute['systemFlags'])[0]
        if (-not $name -or $flag -notmatch '^-?\d+$') {
            $unread.Add([string]$row.DistinguishedName)
            continue
        }
        if (([long]$flag -band 3) -eq 1 -and $Exclude -notcontains $name) { $partition.Add($name) }
    }
    return [pscustomobject]@{ Name = $partition.ToArray(); Unread = $unread.ToArray() }
}
