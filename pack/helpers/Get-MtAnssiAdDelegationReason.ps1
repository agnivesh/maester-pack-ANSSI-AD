function Get-MtAnssiAdDelegationReason {
    <#
    .SYNOPSIS
    Says why a delegation target that no account holds as written is not called unregistered.

    .DESCRIPTION
    Returns a sentence, or an empty string when the absence settles the matter. In order: the
    doubts of Get-MtAnssiAdDelegationDoubt (an IPv6 address, the HOST name held without the port
    or instance or with a trailing dot), a target without a host, then the reasons of
    Get-MtAnssiAdUnsettledReason (mapping not read, other domains, IPv4 address, host outside the
    domain).

    .PARAMETER ServicePrincipalName
    A value of msDS-AllowedToDelegateTo.

    .PARAMETER Registered
    The names held by accounts (Read-MtAnssiAdRegisteredSpn).

    .PARAMETER Mapping
    The table of ConvertFrom-MtAnssiAdSpnMapping, or $null when it was not read.

    .PARAMETER DnsRoot
    The DNS name of the scanned domain.

    .PARAMETER SingleDomain
    Whether the scanned domain is the only domain of its forest.

    .EXAMPLE
    Get-MtAnssiAdDelegationReason -ServicePrincipalName $spn -Registered $held -Mapping $map `
        -DnsRoot 'contoso.com' -SingleDomain $true

    Returns the sentence, or an empty string.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $ServicePrincipalName,
        [Parameter(Mandatory)] [hashtable] $Registered,
        [AllowNull()] [hashtable] $Mapping,
        [Parameter(Mandatory)] [string] $DnsRoot,
        [Parameter(Mandatory)] [bool] $SingleDomain
    )

    $reason = Get-MtAnssiAdDelegationDoubt -ServicePrincipalName $ServicePrincipalName `
        -Registered $Registered -Mapping $Mapping
    if ($reason) { return $reason }
    $hostPart = Get-MtAnssiAdSpnHost -ServicePrincipalName $ServicePrincipalName
    $hostPart = $hostPart.ToLowerInvariant()
    if (-not $hostPart) { return 'it has no host' }
    return Get-MtAnssiAdUnsettledReason -HostName $hostPart -DnsRoot $DnsRoot `
        -SingleDomain $SingleDomain -MappingRead ($null -ne $Mapping)
}
