function Get-MtAnssiAdCriticalObjectScope {
    <#
    .SYNOPSIS
    Finds which critical objects to read in the domain from Maester's data, or says why not.

    .DESCRIPTION
    The accounts and groups are found by the domain SID (Get-MtAnssiAdDomainSid). Schema Admins
    and Enterprise Admins exist only in the forest root domain, which is the domain scanned when
    the RootDSE names the same root and default naming contexts. A domain controller of another
    domain holds no copy of them in the partitions that it answers for, so their permissions
    cannot be read there, even when the SID of the root is known.

    Returns Target (the objects of Get-MtAnssiAdCriticalTarget), Note and Reason. Note says,
    outside the forest root domain, that the two groups were not checked; it is empty in the
    root domain. Reason is a sentence to skip the test with, and Target empty, when the domain
    or the RootDSE was not returned, the domain SID was not read, or the RootDSE does not name
    both naming contexts; it is $null otherwise.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .EXAMPLE
    $scope = Get-MtAnssiAdCriticalObjectScope -State $adState

    Returns the six targets in the forest root domain, four in a child domain.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $State
    )

    $scope = [pscustomobject]@{ Target = @(); Note = ''; Reason = $null }
    $scope.Reason = Get-MtAnssiAdMissingDataReason -State $State -Name 'Domain', 'RootDSE'
    if ($scope.Reason) { return $scope }

    $domainSid = Get-MtAnssiAdDomainSid -Domain $State.Domain
    if (-not $domainSid) {
        $scope.Reason = 'The SID of the domain was not read: the accounts and groups to check ' +
        'are found by it.'
        return $scope
    }
    $default = [string]$State.RootDSE.DefaultNamingContext
    $root = [string]$State.RootDSE.RootDomainNamingContext
    if (-not $default -or -not $root) {
        $scope.Reason = 'The RootDSE does not name the domain and the forest root domain: the ' +
        'objects to check depend on both.'
        return $scope
    }

    if ($default -ne $root) {
        $scope.Note = 'Schema Admins (518) and Enterprise Admins (519) belong to the forest root ' +
        'domain, so a domain controller of this domain cannot show their permissions. They were ' +
        'not checked: run the pack against the forest root domain too. '
    }
    $scope.Target = @(Get-MtAnssiAdCriticalTarget -DomainSid $domainSid -NamingContext $default `
            -IsForestRoot:($default -eq $root))
    return $scope
}
