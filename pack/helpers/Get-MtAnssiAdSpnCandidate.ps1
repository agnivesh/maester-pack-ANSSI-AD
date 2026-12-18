function Get-MtAnssiAdSpnCandidate {
    <#
    .SYNOPSIS
    Lists the service principal names that settle a delegation target, or that leave it in doubt.

    .DESCRIPTION
    A target class/host[:port][/instance] is held when an account holds that exact name, or the
    name of its alias in sPNMappings in the same form (host/host[:port][/instance], with the same
    trailing dot or none). Returns these names in lower case, the target itself first, or nothing
    when the value has no class or no slash. A target whose class has no alias gives only itself.

    With Doubt, returns the other forms instead (Get-MtAnssiAdSpnDoubtName): the names with the
    trailing dot added or taken away, and the HOST name without the port and instance. An account
    that holds only one of them does not settle the target, since Microsoft does not document
    whether the KDC treats them alike. The class of the target may be an alias itself (HOST),
    which the values of the mapping show.

    .PARAMETER ServicePrincipalName
    A value of msDS-AllowedToDelegateTo.

    .PARAMETER Mapping
    The table of ConvertFrom-MtAnssiAdSpnMapping.

    .PARAMETER Doubt
    Return the names that leave the target in doubt.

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

        [switch] $Doubt
    )

    $name = $ServicePrincipalName.Trim().ToLowerInvariant()
    $class = ($name -split '/')[0]
    if (-not $name.Contains('/') -or -not $class) { return @() }

    $rest = ($name -split '/', 2)[1]
    $alias = Get-MtAnssiAdSpnAlias -Class $class -Mapping $Mapping
    if ($Doubt) {
        return Get-MtAnssiAdSpnDoubtName -Class $class -Alias $alias -Rest $rest
    }
    $names = @($name) + @(if ($Mapping.ContainsKey($class)) { "$alias/$rest" })
    return @($names | Select-Object -Unique)
}
