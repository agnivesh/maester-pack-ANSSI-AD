function Get-MtAnssiAdSpnHost {
    <#
    .SYNOPSIS
    Returns the host part of a service principal name.

    .DESCRIPTION
    A service principal name has the form class/host[:port][/name]. Returns the host: the text
    between the first slash and the next colon or slash, without a trailing dot, so that
    cifs/dc1.contoso.com. and cifs/dc1.contoso.com give the same host. Returns an empty string
    when the name has no host part.

    .PARAMETER ServicePrincipalName
    The service principal name, for example ldap/dc1.contoso.com:389/contoso.com.

    .EXAMPLE
    Get-MtAnssiAdSpnHost -ServicePrincipalName 'ldap/dc1.contoso.com:389'

    Returns 'dc1.contoso.com'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string] $ServicePrincipalName
    )

    $parts = $ServicePrincipalName -split '/'
    if ($parts.Count -lt 2) { return '' }
    return (($parts[1] -split ':')[0]).TrimEnd('.')
}
