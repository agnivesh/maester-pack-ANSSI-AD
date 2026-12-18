function Get-MtAnssiAdSchemaClassReach {
    <#
    .SYNOPSIS
    Finds the classes whose objects can be created below an object of a class, at any depth.

    .DESCRIPTION
    Follows Get-MtAnssiAdSchemaClassChild breadth first from the class, so the way to each class
    found is the shortest. Returns a hashtable from the lower case name of each class reached to
    the name of the class it was reached from. The start class is not in it unless a loop leads
    back to it. The answer is kept in the model, so that it is worked out once for each class,
    and a caller must not change it.

    .PARAMETER Model
    The model returned by ConvertTo-MtAnssiAdSchemaClassModel.

    .PARAMETER Start
    The lower case name of the class to start from.

    .EXAMPLE
    Get-MtAnssiAdSchemaClassReach -Model $model -Start 'computer'

    Returns the classes that can be created below a computer object, and below those.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)]
        [pscustomobject] $Model,

        [Parameter(Mandatory)]
        [string] $Start
    )

    if ($Model.Cache.Reach.ContainsKey($Start)) { return $Model.Cache.Reach[$Start] }
    $from = @{}
    $queue = [System.Collections.Generic.Queue[string]]::new()
    $queue.Enqueue($Start)
    while ($queue.Count -gt 0) {
        $parent = $queue.Dequeue()
        foreach ($child in Get-MtAnssiAdSchemaClassChild -Model $Model -Parent $parent) {
            if ($from.ContainsKey($child)) { continue }
            $from[$child] = $parent
            $queue.Enqueue($child)
        }
    }
    $Model.Cache.Reach[$Start] = $from
    return $from
}
