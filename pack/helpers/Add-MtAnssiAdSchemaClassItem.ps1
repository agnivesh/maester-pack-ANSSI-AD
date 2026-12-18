function Add-MtAnssiAdSchemaClassItem {
    <#
    .SYNOPSIS
    Puts a schema class into the table of the classes by name, whatever the other rows hold.

    .DESCRIPTION
    The name of a defunct class can be used again by a new class, so two rows can have the same
    lDAPDisplayName. The class that is not defunct is the one in use: it takes the place of a
    defunct one, in whichever order the rows come, and a defunct class never replaces it. Two
    classes in use with one name cannot be told apart: the item is marked Ambiguous, so that
    neither it nor a class derived from it gets a chain of superclasses
    (Get-MtAnssiAdSchemaClassChain), and both are counted as not assessed. It can have an
    object when one of the two classes can.

    .PARAMETER Class
    The table of the classes by lower case name, which this function fills.

    .PARAMETER Item
    The class, as ConvertTo-MtAnssiAdSchemaClassItem returns it.

    .EXAMPLE
    Add-MtAnssiAdSchemaClassItem -Class $class -Item $item

    Adds the class to the table.
    #>
    [CmdletBinding()]
    [OutputType([void])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [hashtable] $Class,

        [Parameter(Mandatory)]
        [pscustomobject] $Item
    )

    $key = $Item.Name.ToLowerInvariant()
    $known = $Class[$key]
    if ($known -and -not $known.Defunct -and -not $Item.Defunct) {
        $known.Ambiguous = $true
        $known.Instantiable = $known.Instantiable -or $Item.Instantiable
        return
    }
    if (-not $known -or $known.Defunct) { $Class[$key] = $Item }
}
