function Get-MtAnssiAdSchemaClassChild {
    <#
    .SYNOPSIS
    Returns the classes whose objects can be created directly below an object of a class.

    .DESCRIPTION
    A class can be created below a parent when the class of the parent, or one of its
    superclasses, is a possible superior of the class. Uses the model of
    ConvertTo-MtAnssiAdSchemaClassModel and returns lower case class names, each once. A parent
    whose chain of superclasses is not known has none: the caller counts it as not assessed.
    The answer is kept in the model, so that it is worked out once for each class.

    .PARAMETER Model
    The model returned by ConvertTo-MtAnssiAdSchemaClassModel.

    .PARAMETER Parent
    The lower case name of the class of the parent.

    .EXAMPLE
    Get-MtAnssiAdSchemaClassChild -Model $model -Parent 'computer'

    Returns the classes that can be created below a computer object.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)]
        [pscustomobject] $Model,

        [Parameter(Mandatory)]
        [string] $Parent
    )

    if ($Model.Cache.Child.ContainsKey($Parent)) { return $Model.Cache.Child[$Parent] }
    $chain = $Model.Class[$Parent].Chain
    if ($null -eq $chain) { return [string[]]@() }
    $names = foreach ($name in $chain) {
        if ($Model.Inferior.ContainsKey($name)) { $Model.Inferior[$name] }
    }
    $Model.Cache.Child[$Parent] = [string[]]@($names | Select-Object -Unique)
    return $Model.Cache.Child[$Parent]
}
