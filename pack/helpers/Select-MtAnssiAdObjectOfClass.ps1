function Select-MtAnssiAdObjectOfClass {
    <#
    .SYNOPSIS
    Keeps the objects of some classes, and those whose class was not returned.

    .DESCRIPTION
    A value that the identity cannot read behaves in an LDAP filter as if it did not exist
    (MS-ADTS 3.1.1.4.3), so a search by class silently misses an object that hides its
    objectClass, which its owner can do with one deny entry. The filter (objectClass=*) is true
    for every object (MS-ADTS 3.1.1.3.1.3.1): the checks search with it and pick the classes
    here. An object without class is kept, with the Problem that
    ConvertFrom-MtAnssiAdSecurityRow gave it. With Below, it is kept only when it is that
    container or is below it, so that unrelated objects are not counted.

    .PARAMETER Object
    The objects, as Search-MtAnssiAdObjectSecurity returns them.

    .PARAMETER Class
    The classes to keep.

    .PARAMETER Below
    The whole distinguished name of the container where an object without class counts. Without
    it, every object without class counts.

    .EXAMPLE
    Select-MtAnssiAdObjectOfClass -Object $objects -Class 'pKICertificateTemplate'

    Returns the certificate templates and the objects whose class is hidden.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Object,

        [Parameter(Mandatory)]
        [string[]] $Class,

        [string] $Below = ''
    )

    $wanted = [System.Collections.Generic.HashSet[string]]::new($Class,
        [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($item in $Object) {
        $dn = $item.DistinguishedName
        $isKept = if (@($item.ObjectClass).Count -gt 0) {
            $wanted.Overlaps([string[]]$item.ObjectClass)
        } else {
            -not $Below -or $dn -eq $Below -or
            (Test-MtAnssiAdDnBelow -DistinguishedName $dn -ContainerDn $Below)
        }
        if ($isKept) { $item }
    }
}
