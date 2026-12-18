function Add-MtAnssiAdInheritedObject {
    <#
    .SYNOPSIS
    Counts an object once for the place where an entry that it inherits is set.

    .DESCRIPTION
    Keeps for each origin a set of distinguished names, compared without regard to case, so that
    an object with two inherited entries of the same right counts once.

    .PARAMETER Count
    The hashtable from origin to set of names.

    .PARAMETER Origin
    The key of the entry that the object inherits.

    .PARAMETER DistinguishedName
    The name of the object.

    .EXAMPLE
    Add-MtAnssiAdInheritedObject -Count $count -Origin $key -DistinguishedName $dn

    Adds the object to the set of the origin.
    #>
    [CmdletBinding()]
    [OutputType([void])]
    param(
        [Parameter(Mandatory)] [hashtable] $Count,
        [Parameter(Mandatory)] [string] $Origin,
        [Parameter(Mandatory)] [string] $DistinguishedName
    )

    if (-not $Count.ContainsKey($Origin)) {
        $Count[$Origin] = [System.Collections.Generic.HashSet[string]]::new(
            [System.StringComparer]::OrdinalIgnoreCase)
    }
    $null = $Count[$Origin].Add($DistinguishedName)
}
