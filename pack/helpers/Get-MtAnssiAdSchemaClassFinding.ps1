function Get-MtAnssiAdSchemaClassFinding {
    <#
    .SYNOPSIS
    Finds the classes below a parent class from which a dangerous class can be reached.

    .DESCRIPTION
    For each class that can be created directly below the parent, follows the classes that can be
    created below it (Get-MtAnssiAdSchemaClassReach) and, when one of the target classes is the
    class itself or is reached, returns Class (its name), Target (the target classes, with a
    comma) and Path (the shortest way from the parent to the first target, with >).

    .PARAMETER Model
    The model returned by ConvertTo-MtAnssiAdSchemaClassModel.

    .PARAMETER Parent
    The lower case name of the parent class.

    .PARAMETER Target
    The lower case names of the dangerous classes (Get-MtAnssiAdSchemaClassTarget).

    .EXAMPLE
    Get-MtAnssiAdSchemaClassFinding -Model $model -Parent 'computer' -Target $target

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
        [AllowEmptyCollection()]
        [string[]] $Target
    )

    foreach ($child in Get-MtAnssiAdSchemaClassChild -Model $Model -Parent $Parent) {
        $below = Get-MtAnssiAdSchemaClassReach -Model $Model -Start $child
        $hit = @($Target | Where-Object { $_ -eq $child -or $below.ContainsKey($_) } |
                Sort-Object)
        if ($hit.Count -eq 0) { continue }
        $path = [System.Collections.Generic.List[string]]::new()
        for ($node = $hit[0]; $node -ne $child; $node = $below[$node]) {
            $path.Insert(0, $Model.Class[$node].Name)
        }
        [pscustomobject]@{
            Class  = $Model.Class[$child].Name
            Target = ($hit | ForEach-Object { $Model.Class[$_].Name }) -join ', '
            Path   = (@($Model.Class[$Parent].Name, $Model.Class[$child].Name) + $path) -join ' > '
        }
    }
}
