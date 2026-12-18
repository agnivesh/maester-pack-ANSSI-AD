function Get-MtAnssiAdDuplicateDnsZone {
    <#
    .SYNOPSIS
    Finds the DNS zones that are stored in more than one partition.

    .DESCRIPTION
    A zone is an object directly below a CN=MicrosoftDNS container. Its name and its place, the
    part of the distinguished name after CN=MicrosoftDNS (CN=System of the domain, DomainDnsZones,
    ForestDnsZones or a custom partition), are read from the distinguished name, so an object that
    hides its class is judged too. Names are compared without regard to case. A name in two or
    more places is returned in Duplicate, with its Name and the Place list.

    Three kinds of object are not judged and are counted (Get-MtAnssiAdDnsZoneKind): Conflict,
    RootHint and Internal. An object whose distinguished name does not fit the pattern is counted
    in Unparsed: it is not assessed. Compared is the number of zone names that were judged.

    .PARAMETER Zone
    The dnsZone objects, as Read-MtAnssiAdDnsZone returns them in Row.

    .EXAMPLE
    Get-MtAnssiAdDuplicateDnsZone -Zone $read.Row

    Returns Duplicate, Compared, Conflict, RootHint, Internal and Unparsed.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Zone
    )

    $pattern = '^DC=((?:[^,\\]|\\.)+),CN=MicrosoftDNS,(.+)$'
    $placeByName = @{}
    $count = @{ Conflict = 0; RootHint = 0; Internal = 0 }
    $unparsed = 0
    foreach ($item in $Zone) {
        if ([string]$item.DistinguishedName -notmatch $pattern) {
            $unparsed++
            continue
        }
        $name = $Matches[1]
        $place = $Matches[2]
        $kind = Get-MtAnssiAdDnsZoneKind -Name $name
        if ($kind -ne 'Zone') {
            $count[$kind]++
            continue
        }
        $key = $name.ToLowerInvariant()
        if (-not $placeByName.ContainsKey($key)) {
            $placeByName[$key] = [ordered]@{ Name = $name; Place = @{} }
        }
        $placeByName[$key].Place[$place.ToLowerInvariant()] = $place
    }

    $duplicate = foreach ($entry in $placeByName.Values) {
        if ($entry.Place.Count -lt 2) { continue }
        [PSCustomObject]@{
            Name  = $entry.Name
            Place = [string[]]@($entry.Place.Values | Sort-Object)
        }
    }
    return [pscustomobject]@{
        Duplicate = @($duplicate | Sort-Object -Property Name)
        Compared  = $placeByName.Count
        Conflict  = $count.Conflict
        RootHint  = $count.RootHint
        Internal  = $count.Internal
        Unparsed  = $unparsed
    }
}
