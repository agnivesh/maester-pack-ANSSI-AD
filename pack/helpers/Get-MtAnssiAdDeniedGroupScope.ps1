function Get-MtAnssiAdDeniedGroupScope {
    <#
    .SYNOPSIS
    Reads what the check of the Denied RODC Password Replication Group needs from Maester's data.

    .DESCRIPTION
    The group is found by the domain SID followed by 572 (Get-MtAnssiAdDomainSid). Schema Admins
    and Enterprise Admins exist only in the forest root domain, which is the domain scanned when
    the RootDSE names the same root and default naming contexts.

    Returns DomainSid, IsForestRoot, Note and Reason. Note says, outside the forest root domain,
    that Schema Admins and Enterprise Admins were not checked; it is empty in the root domain.
    Reason is a sentence to skip the test with when the domain or the RootDSE was not returned,
    the domain SID was not read, or the RootDSE does not name both naming contexts; it is $null
    otherwise.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .EXAMPLE
    $scope = Get-MtAnssiAdDeniedGroupScope -State $adState

    Returns the domain SID and whether the domain is the forest root domain.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $State
    )

    $scope = [pscustomobject]@{
        DomainSid = $null; IsForestRoot = $false; Note = ''; Reason = $null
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
    $scope.IsForestRoot = $default -eq $root
    if (-not $scope.IsForestRoot) {
        $scope.Note = 'Schema Admins (518) and Enterprise Admins (519) belong to the forest root ' +
        'domain and were not checked. '
    }
    return $scope
}
