function Test-MtAnssiAdSpnIpv6 {
    <#
    .SYNOPSIS
    Tells whether the host of a service principal name is an IPv6 address.

    .DESCRIPTION
    The host is the text between the first slash and the next slash. It is an IPv6 address when it
    starts with a bracket or holds more than one colon (a name has one colon at most, before the
    port). Get-MtAnssiAdSpnHost cuts at the first colon, so it cannot tell.

    .PARAMETER ServicePrincipalName
    The service principal name.

    .EXAMPLE
    Test-MtAnssiAdSpnIpv6 -ServicePrincipalName 'cifs/[fe80::1]:445'

    Returns $true.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $ServicePrincipalName
    )

    $parts = $ServicePrincipalName.Trim() -split '/'
    if ($parts.Count -lt 2) { return $false }
    return $parts[1].StartsWith('[') -or ([regex]::Matches($parts[1], ':')).Count -gt 1
}
