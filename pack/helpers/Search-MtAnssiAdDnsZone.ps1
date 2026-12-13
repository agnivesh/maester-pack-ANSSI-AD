function Search-MtAnssiAdDnsZone {
    <#
    .SYNOPSIS
    Reads the DNS zones below a container or partition, and the objects that may be one.

    .DESCRIPTION
    Windows DNS keeps its zones directly below CN=MicrosoftDNS of a partition or of CN=System. The
    first search finds the dnsZone objects anywhere below the base, and that container. A search
    by class misses a zone that hides its class (MS-ADTS 3.1.1.4.3), so a second search, one level
    deep, reads the class of every object directly below the container. One level is enough: the
    records, of which there can be very many, are below the zones. Containers of that name in
    other places are not searched: a user who may create containers could add any number.

    Returns Row, the zones with name, objectClass and dNSProperty, then the objects that hide
    their class, with an empty Attribute table, and Failure, the error of the second search, $null
    when there was none. Throws when the first search fails.

    A zone that hides its class in another place, or in a container that hides its name, is missed.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .PARAMETER SearchBase
    The distinguished name of the container or partition to search under.

    .EXAMPLE
    Search-MtAnssiAdDnsZone -Evidence $evidence -SearchBase 'DC=DomainDnsZones,DC=contoso,DC=com'

    Returns the zones of the partition.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $Evidence,

        [Parameter(Mandatory)]
        [string] $SearchBase
    )

    $rows = @(Search-MtAnssiAdLdap -Evidence $Evidence -SearchBase $SearchBase `
            -Filter '(|(objectClass=dnsZone)(name=MicrosoftDNS))' `
            -Attribute 'name', 'objectClass' -BinaryAttribute 'dNSProperty')
    $result = [pscustomobject]@{
        Row     = @($rows | Where-Object { $_.Attribute['objectClass'] -contains 'dnsZone' })
        Failure = $null
    }
    $container = "CN=MicrosoftDNS,$SearchBase"
    if ($rows.DistinguishedName -notcontains $container) { return $result }
    try {
        $child = @(Search-MtAnssiAdLdap -Evidence $Evidence -SearchBase $container `
                -Scope OneLevel -Filter '(objectClass=*)' -Attribute 'objectClass')
        $result.Row += @((Split-MtAnssiAdClassRow -Row $child -Class 'dnsZone').Hidden)
    } catch {
        $result.Failure = $_
    }
    return $result
}
