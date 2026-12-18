function Get-MtAnssiAdSpnCandidate {
    <#
    .SYNOPSIS
    Lists the service principal names whose registration lets a delegation target resolve.

    .DESCRIPTION
    A target class/host[:port] resolves when an account holds it, or holds the name of its alias
    in sPNMappings (host/host, with or without the port). Returns these names in lower case, the
    target itself first, or nothing when the value has no class and host part. A target whose
    class has no alias gives only itself.

    .PARAMETER ServicePrincipalName
    A value of msDS-AllowedToDelegateTo.

    .PARAMETER Mapping
    The table of ConvertFrom-MtAnssiAdSpnMapping.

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
        [hashtable] $Mapping
    )

    $name = $ServicePrincipalName.Trim().ToLowerInvariant()
    $hostPart = (Get-MtAnssiAdSpnHost -ServicePrincipalName $name)
    if (-not $hostPart) { return @() }

    $names = [System.Collections.Generic.List[string]]::new()
    $names.Add($name)
    $class = ($name -split '/')[0]
    if ($Mapping.ContainsKey($class)) {
        $alias = $Mapping[$class]
        $withPort = (($name -split '/')[1]).TrimEnd('.')
        foreach ($other in @("$alias/$withPort", "$alias/$hostPart")) {
            if (-not $names.Contains($other)) { $names.Add($other) }
        }
    }
    return $names.ToArray()
}
