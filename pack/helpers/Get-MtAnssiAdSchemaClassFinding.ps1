function Get-MtAnssiAdSchemaClassFinding {
    <#
    .SYNOPSIS
    Finds the classes below a parent class from which a dangerous class can be reached.

    .DESCRIPTION
    For each class that can be created directly below the parent, looks up whether one of the
    target classes is the class itself or can be reached from it, and returns Class (its name),
    Target (the target classes, with a comma) and Path (the shortest way from the parent to the
    first target, with >). The ways come from Get-MtAnssiAdSchemaClassBackward, one walk for each
    target, which the caller gives in Backward.

    .PARAMETER Model
    The model returned by ConvertTo-MtAnssiAdSchemaClassModel.

    .PARAMETER Parent
    The lower case name of the parent class.

    .PARAMETER Backward
    A hashtable from the lower case name of each target class to its result of
    Get-MtAnssiAdSchemaClassBackward.

    .EXAMPLE
    Get-MtAnssiAdSchemaClassFinding -Model $model -Parent 'computer' -Backward $backward

    Returns the classes below computer that allow a dangerous creation.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [pscustomobject] $Model,

        [Parameter(Mandatory)]
        [string] $Parent,

        [Parameter(Mandatory)]
        [hashtable] $Backward
    )

    $target = @($Backward.Keys | Sort-Object)
    foreach ($child in Get-MtAnssiAdSchemaClassChild -Model $Model -Parent $Parent) {
        $hit = @($target | Where-Object { $_ -eq $child -or $Backward[$_].ContainsKey($child) })
        if ($hit.Count -eq 0) { continue }
        $path = [System.Collections.Generic.List[string]]::new()
        for ($node = $child; $node -ne $hit[0];) {
            $node = $Backward[$hit[0]][$node]
            $path.Add($Model.Class[$node].Name)
        }
        [pscustomobject]@{
            Class  = $Model.Class[$child].Name
            Target = ($hit | ForEach-Object { $Model.Class[$_].Name }) -join ', '
            Path   = (@($Model.Class[$Parent].Name, $Model.Class[$child].Name) + $path) -join ' > '
        }
    }
}
