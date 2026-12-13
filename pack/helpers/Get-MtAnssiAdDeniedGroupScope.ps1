function Get-MtAnssiAdDeniedGroupScope {
    <#
    .SYNOPSIS
    Reads what the check of the Denied RODC Password Replication Group needs from Maester's data.

    .DESCRIPTION
    The group is found by the domain SID followed by 572 (Get-MtAnssiAdDomainSid). Schema Admins
    and Enterprise Admins exist only in the forest root domain, which is the domain scanned when
    the RootDSE names the same root and default naming contexts. In another domain, the SID of the
    root is looked up (Get-MtAnssiAdForestRoot).

    Returns DomainSid, ForestRootSid, Gap and Reason. Gap is a markdown-safe sentence that says
    why Schema Admins and Enterprise Admins were not checked when ForestRootSid is empty: the
    test then does not pass. Reason is a sentence to skip the test with when the domain or the
    RootDSE was not returned, the domain SID was not read, or the RootDSE does not name both
    naming contexts; it is $null otherwise.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Domain and Trusts categories.

    .EXAMPLE
    $scope = Get-MtAnssiAdDeniedGroupScope -State $adState

    Returns the SIDs of the domain and of the forest root domain.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $State
    )

    $scope = [pscustomobject]@{
        DomainSid = $null; ForestRootSid = ''; Gap = ''; Reason = $null
    }
    $scope.Reason = Get-MtAnssiAdMissingDataReason -State $State -Name 'Domain', 'RootDSE'
    if ($scope.Reason) { return $scope }

    $scope.DomainSid = Get-MtAnssiAdDomainSid -Domain $State.Domain
    $default = [string]$State.RootDSE.DefaultNamingContext
    $root = [string]$State.RootDSE.RootDomainNamingContext
    if (-not $scope.DomainSid) {
        $scope.Reason = 'The SID of the domain was not read: the group is found by it.'
    } elseif (-not $default -or -not $root) {
        $scope.Reason = 'The RootDSE does not name the forest root domain: Schema Admins and ' +
        'Enterprise Admins are expected only there.'
    }
    if ($scope.Reason) { return $scope }

    if ($default -eq $root) {
        $scope.ForestRootSid = $scope.DomainSid
        return $scope
    }
    $forestRoot = Get-MtAnssiAdForestRoot -State $State
    $scope.ForestRootSid = $forestRoot.Sid
    if (-not $forestRoot.Sid) {
        $scope.Gap = 'Schema Admins (518) and Enterprise Admins (519) belong to the forest root ' +
        "domain and were not checked. $(Get-MtSafeMarkdown $forestRoot.Reason) "
    }
    return $scope
}
