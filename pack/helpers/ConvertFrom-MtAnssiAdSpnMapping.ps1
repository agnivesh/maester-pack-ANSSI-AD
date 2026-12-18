function ConvertFrom-MtAnssiAdSpnMapping {
    <#
    .SYNOPSIS
    Turns the values of sPNMappings into a table from service class to alias.

    .DESCRIPTION
    The sPNMappings attribute of CN=Directory Service holds values of the form alias=class,class.
    The KDC treats a service principal name of such a class as the one of the alias: cifs/server
    is found as host/server. Returns a hashtable from the lower case class to the lower case alias.
    A value without an equals sign, without an alias or without a class is left out.

    .PARAMETER Value
    The values of sPNMappings.

    .EXAMPLE
    ConvertFrom-MtAnssiAdSpnMapping -Value 'host=cifs,http'

    Returns a table in which cifs and http give host.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [string[]] $Value
    )

    $table = @{}
    foreach ($item in $Value) {
        $parts = $item -split '=', 2
        $alias = $parts[0].Trim().ToLowerInvariant()
        if ($parts.Count -lt 2 -or -not $alias) { continue }
        foreach ($class in $parts[1] -split ',') {
            $name = $class.Trim().ToLowerInvariant()
            if ($name) { $table[$name] = $alias }
        }
    }
    return $table
}
