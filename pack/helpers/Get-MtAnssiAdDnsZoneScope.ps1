function Get-MtAnssiAdDnsZoneScope {
    <#
    .SYNOPSIS
    Finds where the DNS zones stored in Active Directory are, on the domain controller read.

    .DESCRIPTION
    Zones are stored below CN=System of the domain naming context (older zones), in the
    DomainDnsZones partition of the domain and in the ForestDnsZones partition of the forest. A
    domain controller holds a DNS partition only when it is a DNS server for it, and lists the
    partitions it holds in the namingContexts of its RootDSE.

    Returns SearchBase (CN=System of the domain and each DNS partition the controller holds),
    Unhosted (the DNS partitions it does not hold, whose zones the pack cannot read there),
    DnsRoot (the DNS name of the domain) and Reason. Reason is a sentence to skip the test with
    when the domain or the RootDSE was not returned, or the DNS name of the domain was not read;
    it is $null otherwise.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .EXAMPLE
    $scope = Get-MtAnssiAdDnsZoneScope -State $adState

    Returns the search bases of the DNS zones.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $State
    )

    $scope = [pscustomobject]@{
        SearchBase = @(); Unhosted = @(); DnsRoot = $null; Reason = $null
    }
    $scope.Reason = Get-MtAnssiAdMissingDataReason -State $State -Name 'Domain', 'RootDSE'
    if ($scope.Reason) { return $scope }

    $scope.DnsRoot = [string]$State.Domain.DnsRoot
    if (-not $scope.DnsRoot) {
        $scope.Reason = 'The DNS name of the domain was not read: the zone that ANSSI rates ' +
        'level 1 is found by it.'
        return $scope
    }

    $rootDse = $State.RootDSE
    $partition = @("DC=DomainDnsZones,$($rootDse.DefaultNamingContext)",
        "DC=ForestDnsZones,$($rootDse.RootDomainNamingContext)")
    $hosted = @($rootDse.NamingContexts | Where-Object { $partition -contains $_ })
    $scope.SearchBase = @("CN=System,$($rootDse.DefaultNamingContext)") + $hosted
    $scope.Unhosted = @($partition | Where-Object { $hosted -notcontains $_ })
    return $scope
}
