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
    KDC accepts it.

    .PARAMETER ServicePrincipalName
    A value of msDS-AllowedToDelegateTo.

    .PARAMETER Mapping
    The table of ConvertFrom-MtAnssiAdSpnMapping.

    .PARAMETER Bare
    Return the name of the alias without the port and instance.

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

        [switch] $Bare
    )

    $name = $ServicePrincipalName.Trim().ToLowerInvariant()
    $hostPart = (Get-MtAnssiAdSpnHost -ServicePrincipalName $name)
    if (-not $hostPart) { return @() }

    $plain = $name -replace '^([^/]*/[^:/]*?)\.(?=[:/]|$)', '$1'
    $class = ($name -split '/')[0]
    $alias = $Mapping[$class]
    $rest = ($plain -split '/', 2)[1]
    if ($Bare) {
        if ($alias -and $rest -ne $hostPart) { return @("$alias/$hostPart") }
        return @()
    }
    $names = [System.Collections.Generic.List[string]]::new()
    foreach ($item in @($name, $plain) + @(if ($alias) { "$alias/$rest" })) {
        if ($item -and -not $names.Contains($item)) { $names.Add($item) }
    }
    return $names.ToArray()
}
