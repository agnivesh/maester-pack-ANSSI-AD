function Get-MtAnssiAdUnsettledReason {
    <#
    .SYNOPSIS
    Says why a delegation target that nobody holds in the domain cannot be called unregistered.

    .DESCRIPTION
    Returns a sentence, or an empty string when the absence settles the matter: the mapping of
    service classes was read, the scanned domain is the only domain of its forest, and the host is
    a single label or in the DNS name of the domain.

    .PARAMETER HostName
    The host of the target, in lower case.

    .PARAMETER DnsRoot
    The DNS name of the scanned domain.

    .PARAMETER SingleDomain
    Whether the scanned domain is the only domain of its forest.

    .PARAMETER MappingRead
    Whether sPNMappings was read.

    .EXAMPLE
    Get-MtAnssiAdUnsettledReason -HostName 'a.fabrikam.com' -DnsRoot 'contoso.com' `
        -SingleDomain $true -MappingRead $true

    Returns the sentence about a host outside the domain.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [string] $HostName,
        [Parameter(Mandatory)] [string] $DnsRoot,
        [Parameter(Mandatory)] [bool] $SingleDomain,
        [Parameter(Mandatory)] [bool] $MappingRead
    )

    $root = $DnsRoot.TrimEnd('.').ToLowerInvariant()
    if (-not $MappingRead) {
        return 'the service classes of sPNMappings were not read, so HOST aliases are unknown'
    }
    if (-not $SingleDomain) {
        return 'the forest has other domains, or its domains were not read, and the service ' +
        'principal name may belong to an account of one of them'
    }
    if ($HostName -match '^\d{1,3}(\.\d{1,3}){3}$') {
        return 'the host is an IP address, which names no account'
    }
    if ($HostName.Contains('.') -and $HostName -ne $root -and -not $HostName.EndsWith(".$root")) {
        return "the host is outside the DNS name of the domain ($root) and may belong to " +
        'another forest'
    }
    return ''
}
