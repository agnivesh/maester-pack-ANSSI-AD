function Get-MtAnssiAdSchemaClassBelow {
    <#
    .SYNOPSIS
    Lists, for each class name, the classes that have it in their chain of superclasses.

    .DESCRIPTION
    A class can be created below a parent when a possible superior of the class is the parent's
    class or one of its superclasses. This is that relation turned round: for the lower case name
    of a class, the instantiable classes whose chain holds it, themselves included, in the order
    of their names. The classes whose chain is not known are left out. The answer is kept in the
    model (Cache.Below), so that it is worked out once.

    .PARAMETER Model
    The model returned by ConvertTo-MtAnssiAdSchemaClassModel.

    .EXAMPLE
    Get-MtAnssiAdSchemaClassBelow -Model $model

    Returns a hashtable from a class name to the names of the classes that derive from it.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)]
        [pscustomobject] $Model
    )

    if ($Model.Cache.ContainsKey('Below')) { return $Model.Cache.Below }
    $below = @{}
    foreach ($key in @($Model.Class.Keys | Sort-Object)) {
        $item = $Model.Class[$key]
        if (-not $item.Instantiable -or $null -eq $item.Chain) { continue }
        foreach ($name in $item.Chain) {
            if (-not $below.ContainsKey($name)) {
                $below[$name] = [System.Collections.Generic.List[string]]::new()
            }
            $below[$name].Add($key)
        }
    }
    $Model.Cache.Below = $below
    return $below
}
