function Get-MtAnssiAdDelegationDoubt {
    <#
    .SYNOPSIS
    Says why a delegation target that no account holds as written cannot be called unregistered.

    .DESCRIPTION
    Returns a sentence, or an empty string. Two cases: the host is an IPv6 address
    (Test-MtAnssiAdSpnIpv6; the exact name was looked up first, so an unheld one is not assessed),
    or the target has a port or an instance name and an account holds only the HOST name of the
    server without them (Get-MtAnssiAdSpnCandidate -Bare), or only the HOST name written with a
    trailing dot (-Dotted). Microsoft does not document the KDC to accept either.

    .PARAMETER ServicePrincipalName
    A value of msDS-AllowedToDelegateTo.

    .PARAMETER Registered
    The names held by accounts (Read-MtAnssiAdRegisteredSpn).

    .PARAMETER Mapping
    The table of ConvertFrom-MtAnssiAdSpnMapping, or $null when it was not read.

    .EXAMPLE
    Get-MtAnssiAdDelegationDoubt -ServicePrincipalName $spn -Registered $held -Mapping $map

    Returns the sentence, or an empty string.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $ServicePrincipalName,
        [Parameter(Mandatory)] [hashtable] $Registered,
        [AllowNull()] [hashtable] $Mapping
    )

    if (Test-MtAnssiAdSpnIpv6 -ServicePrincipalName $ServicePrincipalName) {
        return 'the host is an IPv6 address, which names no account'
    }
    if ($null -eq $Mapping) { return '' }
    $bare = @(Get-MtAnssiAdSpnCandidate -ServicePrincipalName $ServicePrincipalName `
            -Mapping $Mapping -Bare | Where-Object { $Registered.ContainsKey($_) })
    if ($bare.Count -gt 0) {
        return 'an account holds the HOST name of the server without the port or instance, and ' +
        'Microsoft does not document whether the KDC accepts that for a name with them'
    }
    $dotted = @(Get-MtAnssiAdSpnCandidate -ServicePrincipalName $ServicePrincipalName `
            -Mapping $Mapping -Dotted | Where-Object { $Registered.ContainsKey($_) })
    if ($dotted.Count -gt 0) {
        return 'an account holds the HOST name written with a trailing dot, and Microsoft does ' +
        'not document whether the KDC treats it like the name without'
    }
    return ''
}
