function Get-MtAnssiAdSpnAlias {
    <#
    .SYNOPSIS
    Returns the alias that a service class stands for in sPNMappings.

    .DESCRIPTION
    The mapping has the service classes as keys and the alias (host) as value. A class that is an
    alias itself, such as HOST, has no key: it is found among the values, so nothing is
    hard-coded. Returns an empty string for any other class, and for an empty mapping.

    .PARAMETER Class
    The service class, in lower case.

    .PARAMETER Mapping
    The table of ConvertFrom-MtAnssiAdSpnMapping.

    .EXAMPLE
    Get-MtAnssiAdSpnAlias -Class 'cifs' -Mapping $map

    Returns host.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Class,
        [Parameter(Mandatory)] [hashtable] $Mapping
    )

    if ($Mapping.ContainsKey($Class)) { return [string]$Mapping[$Class] }
    if ($Mapping.Values -contains $Class) { return $Class }
    return ''
}
