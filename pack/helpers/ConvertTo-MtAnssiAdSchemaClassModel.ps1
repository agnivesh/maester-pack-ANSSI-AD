function ConvertTo-MtAnssiAdSchemaClassModel {
    <#
    .SYNOPSIS
    Turns the classSchema objects that the pack read into the data to judge their containment.

    .DESCRIPTION
    Takes the rows of Search-MtAnssiAdLdap with lDAPDisplayName, subClassOf, possSuperiors,
    systemPossSuperiors, objectClassCategory and isDefunct, and returns Class (a hashtable by
    lower case name, each an item of ConvertTo-MtAnssiAdSchemaClassItem with its Chain), Cache
    (what Get-MtAnssiAdSchemaClassChild and Get-MtAnssiAdSchemaClassReach worked out), Inferior (a
    hashtable from a lower case class name to the lower case names of the classes that can be
    created below an object of it, by their own possible superiors) and Unassessed (the objects
    without a name and the classes whose chain of superclasses is not known).

    A class inherits the possible superiors of its superclasses and not those of its auxiliary
    classes (Microsoft, "Characteristics of Object Classes"), so only the subClassOf chain counts.
    A defunct class, and an abstract or auxiliary one (objectClassCategory 2 and 3), cannot have
    an object: they are left out of Inferior. A class whose category was not returned is kept.

    .PARAMETER SchemaClass
    The classSchema rows.

    .EXAMPLE
    ConvertTo-MtAnssiAdSchemaClassModel -SchemaClass $rows

    Returns the model to give to Find-MtAnssiAdSchemaClassBelowComputer.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $SchemaClass
    )

    $class = @{}
    $unassessed = [System.Collections.Generic.List[string]]::new()
    foreach ($row in $SchemaClass) {
        $item = ConvertTo-MtAnssiAdSchemaClassItem -Row $row
        if (-not $item) {
            $unassessed.Add([string]$row.DistinguishedName)
            continue
        }
        Add-MtAnssiAdSchemaClassItem -Class $class -Item $item -Unassessed $unassessed
    }

    $inferior = @{}
    foreach ($key in @($class.Keys)) {
        $item = $class[$key]
        $item.Chain = Get-MtAnssiAdSchemaClassChain -Class $class -Name $key
        if (-not $item.Instantiable) { continue }
        if ($null -eq $item.Chain) {
            $unassessed.Add($item.Name)
            continue
        }
        foreach ($superior in @($item.Chain | ForEach-Object { $class[$_].Superior }) |
                Select-Object -Unique) {
            if (-not $inferior.ContainsKey($superior)) {
                $inferior[$superior] = [System.Collections.Generic.List[string]]::new()
            }
            $inferior[$superior].Add($key)
        }
    }
    return [pscustomobject]@{
        Class = $class; Inferior = $inferior; Unassessed = [string[]]$unassessed.ToArray()
        Cache = @{ Child = @{}; Reach = @{} }
    }
}
