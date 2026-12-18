function Find-MtAnssiAdSchemaClassBelowComputer {
    <#
    .SYNOPSIS
    Finds the schema classes that let user, computer or group policy objects be created below a
    computer object.

    .DESCRIPTION
    An object of a class can be created below a parent when the parent's class, or a superclass
    of it, is a possible superior of the class (ConvertTo-MtAnssiAdSchemaClassModel). The parents
    of a computer object are the classes computer, user (its superclass), organizationalPerson,
    person and top. The function follows the classes that can be created below computer, then
    below those, and so on. It reports each class created directly below computer from which an
    object of user, computer, groupPolicyContainer or one of their subclasses can be reached:
    Class (its name), Target (the target classes that can be reached below it, with a comma) and
    Path (the shortest way from computer to the first target, with >). ANSSI gives
    ms-Exch-Storage-Group, a subclass of container allowed below computer, as an example.

    Returns Finding, Unassessed (what ConvertTo-MtAnssiAdSchemaClassModel could not judge) and
    Reason, a sentence when the computer class was not returned, so that nothing can be judged.

    .PARAMETER SchemaClass
    The classSchema rows, as Search-MtAnssiAdLdap returns them.

    .EXAMPLE
    Find-MtAnssiAdSchemaClassBelowComputer -SchemaClass $rows

    Returns the classes that allow a dangerous creation below a computer object.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $SchemaClass
    )

    $model = ConvertTo-MtAnssiAdSchemaClassModel -SchemaClass $SchemaClass
    $result = [pscustomobject]@{
        Finding = @(); Unassessed = $model.Unassessed; Reason = $null
    }
    if ($null -eq $model.Class['computer'].Chain) {
        $result.Reason = 'The schema did not return the computer class with its superclasses.'
        return $result
    }

    $target = @(Get-MtAnssiAdSchemaClassTarget -Model $model)
    $result.Finding = @(foreach ($child in Get-MtAnssiAdSchemaClassChild -Model $model `
                -Parent 'computer') {
            $below = Get-MtAnssiAdSchemaClassReach -Model $model -Start $child
            $hit = @($target | Where-Object { $_ -eq $child -or $below.ContainsKey($_) } |
                    Sort-Object)
            if ($hit.Count -eq 0) { continue }
            $path = [System.Collections.Generic.List[string]]::new()
            for ($node = $hit[0]; $node -ne $child; $node = $below[$node]) {
                $path.Insert(0, $model.Class[$node].Name)
            }
            [pscustomobject]@{
                Class  = $model.Class[$child].Name
                Target = ($hit | ForEach-Object { $model.Class[$_].Name }) -join ', '
                Path   = (@('computer', $model.Class[$child].Name) + $path) -join ' > '
            }
        })
    return $result
}
