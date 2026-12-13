function Get-MtAnssiAdDnsZoneScope {
    <#
    .SYNOPSIS
    Finds where the DNS zones stored in Active Directory are, on the domain controller read.

    .DESCRIPTION
    Zones are stored below CN=System of the domain naming context (older zones), in the
    DomainDnsZones partition of the domain, in the ForestDnsZones partition of the forest, and in
    any custom application partition created for DNS. A domain controller holds a DNS partition
    only when it is a DNS server for it, and lists the partitions it holds in the namingContexts
    of its RootDSE. The custom partitions are the other application partitions of the forest
    (Get-MtAnssiAdApplicationPartition, from the crossRefs of CN=Partitions), except the
    DomainDnsZones partitions of other domains, whose zones belong to those domains. The
    directory does not mark which custom partitions hold DNS zones. A partition whose type was
    not returned is handled like a custom one.

    Returns:

    - SearchBase: CN=System of the domain and the standard DNS partitions the controller holds;
    - CustomBase: the custom partitions it holds;
    - Unhosted: the standard DNS partitions (DomainDnsZones, ForestDnsZones) it does not hold,
      whose zones were not assessed;
    - UnreadCrossRef: the crossRefs returned without their nCName, and the objects of
      CN=Partitions that hide their class: each may stand for a partition;
    - Note: the custom partitions it does not hold (Format-MtAnssiAdUncheckedPartition). They may
      hold no DNS zone, so they do not prevent a verdict;
    - DnsRoot: the DNS name of the domain;
    - Reason: a sentence to skip the test with when the domain or the RootDSE was not returned,
      the DNS name of the domain was not read, or the crossRefs could not be read
      (Read-MtAnssiAdObject); it is $null otherwise.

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
        SearchBase = @(); CustomBase = @(); Unhosted = @(); UnreadCrossRef = @(); Note = ''
        DnsRoot = $null; Reason = $null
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
        -Class 'crossRef' -Attribute 'nCName', 'systemFlags', 'Enabled', 'objectClass' `
        -RequireRow
    if ($read.Reason) {
        $scope.Reason = $read.Reason
        return $scope
    }

    $application = Get-MtAnssiAdApplicationPartition -CrossRef $read.Row -Exclude @(
        [string]$rootDse.ConfigurationNamingContext, [string]$rootDse.SchemaNamingContext,
        [string]$rootDse.DefaultNamingContext, [string]$rootDse.RootDomainNamingContext)
    $standard = @("DC=DomainDnsZones,$($rootDse.DefaultNamingContext)",
        "DC=ForestDnsZones,$($rootDse.RootDomainNamingContext)")
    $custom = @($application.Name + $application.Untyped | Where-Object {
            $_ -notlike 'DC=DomainDnsZones,*' -and $standard -notcontains $_
        })
    $hosted = @($rootDse.NamingContexts | Where-Object { $standard -contains $_ })
    $scope.SearchBase = @("CN=System,$($rootDse.DefaultNamingContext)") + $hosted
    $scope.Unhosted = @($standard | Where-Object { $hosted -notcontains $_ })
    $scope.CustomBase = @($rootDse.NamingContexts | Where-Object { $custom -contains $_ })
    $scope.UnreadCrossRef = @($application.Unread) +
    @($read.Hidden | ForEach-Object { $_.DistinguishedName })
    $unchecked = @($custom | Where-Object { $scope.CustomBase -notcontains $_ })
    $scope.Note = Format-MtAnssiAdUncheckedPartition `
        -Custom @($unchecked | Where-Object { $application.Untyped -notcontains $_ }) `
        -Untyped @($unchecked | Where-Object { $application.Untyped -contains $_ })
    return $scope
}
