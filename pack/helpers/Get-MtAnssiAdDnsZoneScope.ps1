function Get-MtAnssiAdDnsZoneScope {
    <#
    .SYNOPSIS
    Finds where the DNS zones stored in Active Directory are, on the domain controller read.

    .DESCRIPTION
    Zones are stored below CN=System of the domain naming context (older zones), in the
    DomainDnsZones partition of the domain, in the ForestDnsZones partition of the forest, and in
    any custom application partition created for DNS. A domain controller holds a DNS partition
    only when it is a DNS server for it, and lists the partitions it holds in the namingContexts
    of its RootDSE. The directory does not mark which application partitions hold DNS zones, so
    every application partition of the forest (Get-MtAnssiAdApplicationPartition, from the
    crossRefs of CN=Partitions) is a candidate, except the DomainDnsZones partitions of other
    domains, whose zones belong to those domains.

    Returns SearchBase (CN=System of the domain and each candidate partition the controller
    holds), Unhosted (the candidates it does not hold, and crossRefs that could not be read: their
    zones were not assessed), DnsRoot (the DNS name of the domain) and Reason. Reason is a
    sentence to skip the test with when the domain or the RootDSE was not returned, the DNS name
    of the domain was not read, or the crossRefs could not be read (Read-MtAnssiAdObject); it is
    $null otherwise.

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
    $read = Read-MtAnssiAdObject -State $State -Subject 'partitions of the forest' `
        -SearchBase "CN=Partitions,$($rootDse.ConfigurationNamingContext)" `
        -Filter '(objectClass=crossRef)' -Attribute 'nCName', 'systemFlags' -RequireRow
    if ($read.Reason) {
        $scope.Reason = $read.Reason
        return $scope
    }

    $application = @(Get-MtAnssiAdApplicationPartition -CrossRef $read.Row -Exclude @(
            [string]$rootDse.ConfigurationNamingContext, [string]$rootDse.SchemaNamingContext))
    $candidate = @("DC=DomainDnsZones,$($rootDse.DefaultNamingContext)",
        "DC=ForestDnsZones,$($rootDse.RootDomainNamingContext)") +
    @($application | Where-Object { $_ -notlike 'DC=DomainDnsZones,*' })
    $partition = [System.Collections.Generic.List[string]]::new()
    foreach ($name in $candidate) {
        if ($partition -notcontains $name) { $partition.Add($name) }
    }
    $hosted = @($rootDse.NamingContexts | Where-Object { $partition -contains $_ })
    $scope.SearchBase = @("CN=System,$($rootDse.DefaultNamingContext)") + $hosted
    $scope.Unhosted = @($partition | Where-Object { $hosted -notcontains $_ })
    return $scope
}
