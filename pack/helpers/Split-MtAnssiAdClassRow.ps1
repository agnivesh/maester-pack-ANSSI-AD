function Split-MtAnssiAdClassRow {
    <#
    .SYNOPSIS
    Picks the rows of some classes after a search, and those whose class was not returned.

    .DESCRIPTION
    A value that the identity cannot read behaves in an LDAP filter as if it did not exist
    (MS-ADTS 3.1.1.4.3), so a search by class misses an object that hides its objectClass, and
    nothing shows it. The checks therefore search with a filter that does not need the class and
    pick the classes here. Returns Row, the objects of the classes, and Hidden, the objects
    returned without objectClass: they may be of these classes and are not assessed.

    The search bases are never in Hidden: their names say what they are, and Windows lets only
    SYSTEM read some of them by default (crossRefContainer, CN=Partitions).

    .PARAMETER Row
    The rows of Search-MtAnssiAdLdap, read with objectClass.

    .PARAMETER Class
    The classes to keep. When there is none, every row is kept and Hidden is empty.

    .PARAMETER SearchBase
    The distinguished names that were searched.

    .EXAMPLE
    Split-MtAnssiAdClassRow -Row $rows -Class 'displaySpecifier' -SearchBase $base

    Returns the display specifiers in Row and the objects that hide their class in Hidden.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Row,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]] $Class,

        [string[]] $SearchBase = @()
    )

    if ($Class.Count -eq 0) { return [pscustomobject]@{ Row = $Row; Hidden = @() } }
    $wanted = [System.Collections.Generic.HashSet[string]]::new($Class,
        [System.StringComparer]::OrdinalIgnoreCase)
    $kept = [System.Collections.Generic.List[object]]::new()
    $hidden = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $Row) {
        $own = [string[]]@($item.Attribute['objectClass'] | Where-Object { $_ })
        if ($wanted.Overlaps($own)) {
            $kept.Add($item)
        } elseif ($own.Count -eq 0 -and $SearchBase -notcontains $item.DistinguishedName) {
            $hidden.Add($item)
        }
    }
    return [pscustomobject]@{ Row = $kept.ToArray(); Hidden = $hidden.ToArray() }
}
