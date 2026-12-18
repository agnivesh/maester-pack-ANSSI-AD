function Get-MtAnssiAdSpnCandidate {
    <#
    .SYNOPSIS
    Lists the service principal names whose registration lets a delegation target resolve.

    .DESCRIPTION
    A target class/host[:port][/instance] resolves when an account holds it, or holds the name of
    its alias in sPNMappings with the same port and instance (host/host[:port][/instance]). A host
    written with a trailing dot is named without it too. Returns these names in lower case, the
    target itself first, or nothing when the value has no class and host part. A target whose
    class has no alias gives only itself.

    With Bare, returns instead the name of the alias without the port and instance
    (host/host), when the class has an alias and the target has a port or an instance. An account
    that holds only that name does not settle the target: Microsoft does not document whether the
    KDC accepts it. The class of the target may be an alias itself (HOST), which the values of the
    mapping show.

    .PARAMETER ServicePrincipalName
    A value of msDS-AllowedToDelegateTo.

    .PARAMETER Mapping
    The table of ConvertFrom-MtAnssiAdSpnMapping.

    .PARAMETER Bare
    Return the name of the alias without the port and instance.

    .PARAMETER Dotted
    Return the name of the alias with the same port and instance and a dot after the host: an
    account may hold it that way, and Microsoft does not document whether the KDC treats the two
    alike.

    .EXAMPLE
    Get-MtAnssiAdSpnCandidate -ServicePrincipalName 'cifs/app1.contoso.com' -Mapping $map

    Returns cifs/app1.contoso.com and host/app1.contoso.com.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)] [AllowEmptyString()]
        [string] $ServicePrincipalName,

        [Parameter(Mandatory)]
        [hashtable] $Mapping,

        [switch] $Bare,

        [switch] $Dotted
    )

    $name = $ServicePrincipalName.Trim().ToLowerInvariant()
    $class = ($name -split '/')[0]
    if (-not $name.Contains('/') -or -not $class) { return @() }

    $hostPart = Get-MtAnssiAdSpnHost -ServicePrincipalName $name
    $plain = $name -replace '^([^/]*/[^:/]*?)\.(?=[:/]|$)', '$1'
    $alias = Get-MtAnssiAdSpnAlias -Class $class -Mapping $Mapping
    $rest = ($plain -split '/', 2)[1]
    if ($Bare -or $Dotted) {
        if (-not $alias -or -not $hostPart) { return @() }
        if ($Dotted) { return @("$alias/" + ($rest -replace '^([^:/]+)', '$1.')) }
        if ($rest -ne $hostPart) { return @("$alias/$hostPart") }
        return @()
    }
    $names = @($name, $plain) + @(if ($Mapping.ContainsKey($class)) { "$alias/$rest" })
    return @($names | Where-Object { $_ } | Select-Object -Unique)
}
