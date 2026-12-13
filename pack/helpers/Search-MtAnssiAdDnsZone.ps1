function Search-MtAnssiAdDnsZone {
    <#
    .SYNOPSIS
    Reads the DNS zones below a container or partition, and the objects that may be one.

    .DESCRIPTION
    Windows DNS keeps its zones directly below a container named MicrosoftDNS. The first search
    finds the dnsZone objects anywhere below the base, and these containers. A search by class
    misses a zone that hides its class (MS-ADTS 3.1.1.4.3), so a second search, one level deep,
    reads the class of every object directly below each container. One level is enough: the
    records, of which there can be very many, are below the zones.

    Returns the zones with name, objectClass and dNSProperty, then the objects that hide their
    class, with an empty Attribute table. Throws when a search fails.

    A zone that hides its class in a container that hides its name is still missed.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .PARAMETER SearchBase
    The distinguished name of the container or partition to search under.

    .EXAMPLE
    Search-MtAnssiAdDnsZone -Evidence $evidence -SearchBase 'DC=DomainDnsZones,DC=contoso,DC=com'

    Returns the zones of the partition.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $Evidence,

        [Parameter(Mandatory)]
        [string] $SearchBase
    )

    $rows = @(Search-MtAnssiAdLdap -Evidence $Evidence -SearchBase $SearchBase `
            -Filter '(|(objectClass=dnsZone)(name=MicrosoftDNS))' `
            -Attribute 'name', 'objectClass' -BinaryAttribute 'dNSProperty')
    $result = @($rows | Where-Object { $_.Attribute['objectClass'] -contains 'dnsZone' })
    foreach ($container in $rows) {
        $dn = $container.DistinguishedName
        if ($dn -notlike 'CN=MicrosoftDNS,*') { continue }
        $child = @(Search-MtAnssiAdLdap -Evidence $Evidence -SearchBase $dn -Scope OneLevel `
                -Filter '(objectClass=*)' -Attribute 'objectClass')
        $result += @((Split-MtAnssiAdClassRow -Row $child -Class 'dnsZone').Hidden)
    }
    return $result
}
