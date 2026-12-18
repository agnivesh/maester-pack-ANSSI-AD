function Get-MtAnssiAdDnsZoneKind {
    <#
    .SYNOPSIS
    Says whether a name below CN=MicrosoftDNS is a zone that can be stored twice.

    .DESCRIPTION
    Returns Conflict for a conflict object (the name has a CNF: part, made by replication when
    two domain controllers create the same name), RootHint for RootDNSServers (the root hints, not
    a zone), Internal for a name that starts with two dots (deleted zones that the DNS server
    keeps, and trust anchors), and Zone for any other name.

    .PARAMETER Name
    The name of the object, as it appears in its distinguished name.

    .EXAMPLE
    Get-MtAnssiAdDnsZoneKind -Name 'contoso.com'

    Returns Zone.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string] $Name
    )

    if ($Name -match '\\0ACNF:|\nCNF:') { return 'Conflict' }
    if ($Name -ieq 'RootDNSServers') { return 'RootHint' }
    if ($Name.StartsWith('..')) { return 'Internal' }
    return 'Zone'
}
