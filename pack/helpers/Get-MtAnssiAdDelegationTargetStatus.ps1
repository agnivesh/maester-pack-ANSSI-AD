function Get-MtAnssiAdDelegationTargetStatus {
    <#
    .SYNOPSIS
    Says whether a constrained delegation target names a service that an account holds.

    .DESCRIPTION
    Returns Status and Reason. Registered: an account holds the target as written, or its HOST
    alias with the same port and instance (Get-MtAnssiAdSpnCandidate). Unregistered: nobody
    holds it, which can be told only when the scanned domain is the only domain of the forest (a
    service principal name may belong to an account of any domain of the forest) and the host is
    a single label or in the DNS name of the domain (a host elsewhere may belong to another
    forest). NotAssessed otherwise, with the reason (Get-MtAnssiAdDelegationDoubt): a host that is
    an IP address that no account holds as written, an account that holds only the HOST name
    without the port or instance of the target, or the mapping of service classes not read, since
    the class could then have an alias.

    .PARAMETER ServicePrincipalName
    A value of msDS-AllowedToDelegateTo.

    .PARAMETER Registered
    The names held by accounts, as Read-MtAnssiAdRegisteredSpn returns them.

    .PARAMETER Mapping
    The table of ConvertFrom-MtAnssiAdSpnMapping, or $null when it was not read.

    .PARAMETER DnsRoot
    The DNS name of the scanned domain.

    .PARAMETER SingleDomain
    Whether the scanned domain is the only domain of its forest.

    .EXAMPLE
    Get-MtAnssiAdDelegationTargetStatus -ServicePrincipalName $spn -Registered $held `
        -Mapping $map -DnsRoot 'contoso.com' -SingleDomain $true

    Returns the status of the target.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $ServicePrincipalName,
        [Parameter(Mandatory)] [hashtable] $Registered,
        [AllowNull()] [hashtable] $Mapping,
        [Parameter(Mandatory)] [string] $DnsRoot,
        [Parameter(Mandatory)] [bool] $SingleDomain
    )

    $hostPart = Get-MtAnssiAdSpnHost -ServicePrincipalName $ServicePrincipalName
    $hostPart = $hostPart.ToLowerInvariant()
    if (-not $hostPart) {
        return [pscustomobject]@{
            Status = 'NotAssessed'; Reason = 'it is not a service principal name with a host'
        }
    }
    $alias = if ($null -ne $Mapping) { $Mapping } else { @{} }
    $names = Get-MtAnssiAdSpnCandidate -ServicePrincipalName $ServicePrincipalName -Mapping $alias
    if (@($names | Where-Object { $Registered.ContainsKey($_) }).Count -gt 0) {
        return [pscustomobject]@{ Status = 'Registered'; Reason = '' }
    }
    $reason = Get-MtAnssiAdDelegationDoubt -ServicePrincipalName $ServicePrincipalName `
        -Registered $Registered -Mapping $Mapping
    if (-not $reason) {
        $reason = Get-MtAnssiAdUnsettledReason -HostName $hostPart -DnsRoot $DnsRoot `
            -SingleDomain $SingleDomain -MappingRead ($null -ne $Mapping)
    }
    $status = 'Unregistered'
    if ($reason) { $status = 'NotAssessed' }
    return [pscustomobject]@{ Status = $status; Reason = $reason }
}
