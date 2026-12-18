function Add-MtAnssiAdSchemaClassItem {
    <#
    .SYNOPSIS
    Puts a schema class into the table of the classes by name, whatever the other rows hold.

    .DESCRIPTION
    The name of a defunct class can be used again by a new class, so two rows can have the same
    lDAPDisplayName. The class that is not defunct is the one in use: it takes the place of a
    defunct one, in whichever order the rows come, and a defunct class never replaces it. Two
    classes in use with one name cannot be told apart: the first is kept and the name is added
    to Unassessed, so that nothing that follows from either is judged as certain.

    .PARAMETER Class
    The table of the classes by lower case name, which this function fills.

    .PARAMETER Item
    The class, as ConvertTo-MtAnssiAdSchemaClassItem returns it.

    .PARAMETER Unassessed
    The list of what was not assessed, which this function fills.

    .EXAMPLE
    Add-MtAnssiAdSchemaClassItem -Class $class -Item $item -Unassessed $unassessed

    Adds the class to the table.
    #>
    [CmdletBinding()]
    [OutputType([void])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [hashtable] $Class,

        [Parameter(Mandatory)]
        [pscustomobject] $Item,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.List[string]] $Unassessed
    )

    $key = $Item.Name.ToLowerInvariant()
    $known = $Class[$key]
    if ($known -and -not $known.Defunct -and -not $Item.Defunct) {
        $Unassessed.Add($Item.Name)
        return
    }
    if (-not $known -or $known.Defunct) { $Class[$key] = $Item }
}
