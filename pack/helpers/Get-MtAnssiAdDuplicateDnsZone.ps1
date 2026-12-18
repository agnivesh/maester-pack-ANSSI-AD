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

    Three kinds of object are not judged and are counted: conflict objects (Conflict, a name with
    CNF: that replication made when two domain controllers created the same name), the root hints
    zone RootDNSServers (RootHint), and the objects whose name starts with two dots (Internal:
    deleted zones that the DNS server keeps, and trust anchors). An object whose distinguished
    name does not fit the pattern is counted in Unparsed: it is not assessed.

    .PARAMETER Zone
    The dnsZone objects, as Read-MtAnssiAdDnsZone returns them in Row.

    .EXAMPLE
    Get-MtAnssiAdDuplicateDnsZone -Zone $read.Row

    Returns Duplicate, Conflict, RootHint, Internal and Unparsed.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Zone
    )

    $placeByName = @{}
    $conflict = 0
    $rootHint = 0
    $internal = 0
    $unparsed = 0
    foreach ($item in $Zone) {
        $dn = [string]$item.DistinguishedName
        if ($dn -notmatch '^DC=((?:[^,\\]|\\.)+),CN=MicrosoftDNS,(.+)$') {
            $unparsed++
            continue
        }
        $name = $Matches[1]
        $place = $Matches[2]
        if ($name -match '\\0ACNF:|\nCNF:') {
            $conflict++
        } elseif ($name -ieq 'RootDNSServers') {
            $rootHint++
        } elseif ($name.StartsWith('..')) {
            $internal++
        } else {
            $key = $name.ToLowerInvariant()
            if (-not $placeByName.ContainsKey($key)) {
                $placeByName[$key] = [ordered]@{ Name = $name; Place = @{} }
            }
            $placeByName[$key].Place[$place.ToLowerInvariant()] = $place
        }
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
        Conflict  = $conflict
        RootHint  = $rootHint
        Internal  = $internal
        Unparsed  = $unparsed
    }
}
