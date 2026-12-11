function Get-MtAnssiAdApplicationPartition {
    <#
    .SYNOPSIS
    Lists the application partitions of the forest from its crossRef objects.

    .DESCRIPTION
    Follows Microsoft's "Enumerating Application Directory Partitions in a Forest": a crossRef
    whose systemFlags has FLAG_CR_NTDS_NC (1) and not FLAG_CR_NTDS_DOMAIN (2) stands for an
    application partition, or for the configuration or schema partition, which are left out by
    their nCName. Returns the nCName of each application partition.

    A crossRef returned without its nCName or a numeric systemFlags (the identity may lack read
    access) cannot be told apart: its own distinguished name is returned instead, so that the
    caller names it as a partition it could not assess.

    .PARAMETER CrossRef
    The crossRef objects as Search-MtAnssiAdLdap returns them, with nCName and systemFlags.

    .PARAMETER Exclude
    The configuration and schema naming contexts.

    .EXAMPLE
    Get-MtAnssiAdApplicationPartition -CrossRef $rows -Exclude $configNc, $schemaNc

    Returns, for example, DC=ForestDnsZones,DC=contoso,DC=com.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $CrossRef,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]] $Exclude
    )

    foreach ($row in $CrossRef) {
        $name = [string]@($row.Attribute['nCName'])[0]
        $flag = [string]@($row.Attribute['systemFlags'])[0]
        if (-not $name -or $flag -notmatch '^-?\d+$') {
            [string]$row.DistinguishedName
            continue
        }
        if (([long]$flag -band 3) -eq 1 -and $Exclude -notcontains $name) { $name }
    }
}
