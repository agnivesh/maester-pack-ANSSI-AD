function Get-MtAnssiAdDelegationDoubt {
    <#
    .SYNOPSIS
    Says why a delegation target that no account holds as written cannot be called unregistered.

    .DESCRIPTION
    Returns a sentence, or an empty string. Two cases: the host is an IPv6 address
    (Test-MtAnssiAdSpnIpv6; the exact name was looked up first, so an unheld one is not assessed),
    or an account holds the name of the target only in another form (Get-MtAnssiAdSpnCandidate
    -Doubt): the HOST name without the port or instance, or the name with the trailing dot of the
    host added or taken away. Microsoft does not document the KDC to accept either way.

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
    $alias = if ($null -ne $Mapping) { $Mapping } else { @{} }
    $other = @(Get-MtAnssiAdSpnCandidate -ServicePrincipalName $ServicePrincipalName `
            -Mapping $alias -Doubt | Where-Object { $Registered.ContainsKey($_) })
    if ($other.Count -gt 0) {
        return 'an account holds the name in another form (the HOST name without the port or ' +
        'instance, or the name written with or without the trailing dot), and Microsoft does ' +
        'not document whether the KDC treats them alike'
    }
    return ''
}
