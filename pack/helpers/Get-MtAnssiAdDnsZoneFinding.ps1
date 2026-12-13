function Get-MtAnssiAdDnsZoneFinding {
    <#
    .SYNOPSIS
    Reads the dynamic update setting of each DNS zone, with the ANSSI level of the zone.

    .DESCRIPTION
    Returns one row per zone with Name, DistinguishedName, Type and AllowUpdate (from
    Get-MtAnssiAdDnsZoneSetting: Type 1 is a primary zone; AllowUpdate 0 none, 1 nonsecure and
    secure, 2 secure only; $null when not read), Partition (the custom partition that holds the
    zone, $null for the standard places) and Level. ANSSI checks the zone of the domain
    and the _msdcs zones at level 1 and every other zone at level 3. Zones whose name starts
    with two dots (deleted zones kept by the DNS server, trust anchors) are left out. Rows are
    sorted by level, then name.

    .PARAMETER Zone
    The dnsZone objects, as Read-MtAnssiAdDnsZone returns them in Row: DistinguishedName, an
    Attribute table with name and dNSProperty (bytes), and Partition.

    .PARAMETER DnsRoot
    The DNS name of the domain.

    .EXAMPLE
    Get-MtAnssiAdDnsZoneFinding -Zone $zones -DnsRoot 'contoso.com'

    Returns rows with Name, DistinguishedName, Type, AllowUpdate, Partition and Level.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Zone,

        [Parameter(Mandatory)]
        [string] $DnsRoot
    )

    $rows = foreach ($item in $Zone) {
        $name = [string]@($item.Attribute['name'])[0]
        if (-not $name -and $item.DistinguishedName -match '^DC=([^,]+),') { $name = $Matches[1] }
        if ($name.StartsWith('..')) { continue }
        $level = 3
        if ($name -eq $DnsRoot -or $name -like '_msdcs.*') { $level = 1 }
        $setting = Get-MtAnssiAdDnsZoneSetting -Property $item.Attribute['dNSProperty']
        [PSCustomObject]@{
            Name              = $name
            DistinguishedName = $item.DistinguishedName
            Type              = $setting.Type
            AllowUpdate       = $setting.AllowUpdate
            Partition         = $item.Partition
            Level             = $level
        }
    }
    return @($rows | Sort-Object -Property Level, Name)
}
