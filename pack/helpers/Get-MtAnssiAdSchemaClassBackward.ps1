function Get-MtAnssiAdSchemaClassBackward {
    <#
    .SYNOPSIS
    Finds, in one walk, every class from which a target class can be reached, and the way.

    .DESCRIPTION
    Walks from the target to the classes that can be its parent, then to theirs, and so on, so
    that the way found for a class is a shortest one. The classes are visited in the order of
    their names, so the way is the same from run to run. Returns a hashtable from the lower case
    name of each class that can reach the target to the name of the next class on its way. The
    target itself is not in it unless a loop leads back to it.

    .PARAMETER Model
    The model returned by ConvertTo-MtAnssiAdSchemaClassModel.

    .PARAMETER Target
    The lower case name of the target class.

    .EXAMPLE
    Get-MtAnssiAdSchemaClassBackward -Model $model -Target 'user'

    Returns the classes that can lead to a user object, with their next step.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)]
        [pscustomobject] $Model,

        [Parameter(Mandatory)]
        [string] $Target
    )

    $below = Get-MtAnssiAdSchemaClassBelow -Model $Model
    $next = @{}
    $visited = [System.Collections.Generic.HashSet[string]]::new([string[]]@($Target))
    $expanded = [System.Collections.Generic.HashSet[string]]::new()
    $queue = [System.Collections.Generic.Queue[string]]::new()
    $queue.Enqueue($Target)
    while ($queue.Count -gt 0) {
        $class = $queue.Dequeue()
        $superior = @($Model.Class[$class].Chain |
                ForEach-Object { $Model.Class[$_].Superior } | Select-Object -Unique)
        $fresh = $superior | Where-Object { $expanded.Add($_) -and $below.ContainsKey($_) }
        foreach ($name in $fresh) {
            foreach ($parent in $below[$name] | Where-Object { $visited.Add($_) }) {
                $next[$parent] = $class
                $queue.Enqueue($parent)
            }
        }
    }
    return $next
}
