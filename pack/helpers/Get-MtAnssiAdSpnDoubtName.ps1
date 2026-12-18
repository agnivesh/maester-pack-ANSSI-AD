function Get-MtAnssiAdSpnDoubtName {
    <#
    .SYNOPSIS
    Lists the other forms of a delegation target and of its HOST alias.

    .DESCRIPTION
    A target is held when an account holds its exact name, or the HOST name with the same port,
    instance and trailing dot (or none). Microsoft does not document whether the KDC treats
    another form alike, so an account that holds only one of these leaves the target in doubt:
    the same names with the trailing dot of the host added or taken away, and, for a target with
    a port or an instance, the HOST name without them (with and without the dot). Names that
    count as held are left out. Returns nothing when the host is empty or a bracketed IPv6
    address. All names are in lower case.

    .PARAMETER Class
    The service class of the target, in lower case.

    .PARAMETER Alias
    The alias of the class (Get-MtAnssiAdSpnAlias), or an empty string.

    .PARAMETER Rest
    What follows the class and the slash, as written.

    .EXAMPLE
    Get-MtAnssiAdSpnDoubtName -Class cifs -Alias host -Rest 'app.contoso.com'

    Returns cifs/app.contoso.com. and host/app.contoso.com.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)] [string] $Class,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Alias,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Rest
    )

    $segment = [regex]::Match($Rest, '^[^:/]*').Value
    if (-not $segment -or $segment.StartsWith('[')) { return @() }
    $tail = $Rest.Substring($segment.Length)
    $other = if ($segment.EndsWith('.')) { $segment.TrimEnd('.') } else { "$segment." }
    $names = @("$Class/$other$tail")
    $held = @("$Class/$Rest")
    if ($Alias) {
        $held += "$Alias/$Rest"
        $names += "$Alias/$other$tail"
        if ($tail) { $names += "$Alias/$segment", "$Alias/$other" }
    }
    return @($names | Where-Object { $_ -notin $held } | Select-Object -Unique)
}
