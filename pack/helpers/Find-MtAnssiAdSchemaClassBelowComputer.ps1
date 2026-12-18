function Find-MtAnssiAdSchemaClassBelowComputer {
    <#
    .SYNOPSIS
    Finds the schema classes that let user, computer or group policy objects be created below a
    computer object.

    .DESCRIPTION
    An object of a class can be created below a parent when the parent's class, or a superclass
    of it, is a possible superior of the class (ConvertTo-MtAnssiAdSchemaClassModel). The parents
    of a computer object are the classes computer, user (its superclass), organizationalPerson,
    person and top, and an object of a class derived from computer (msDS-ManagedServiceAccount
    for one) is a computer object too. The function follows the classes that can be created
    below computer, then below those, and so on, and does the same from each class derived from
    computer. It reports each class created directly below such a parent from which an object of
    user, computer, groupPolicyContainer or one of their subclasses can be reached, once: Class
    (its name), Target (the target classes that can be reached below it, with a comma) and Path
    (the shortest way from the parent to the first target, with >). ANSSI gives
    ms-Exch-Storage-Group, a subclass of container allowed below computer, as an example.

    Microsoft ships msDS-GroupManagedServiceAccount, a subclass of computer, with computer among
    its possible superiors (Windows Server 2012 and later). That class is the default of Windows
    below any parent walked here, which is computer or derives from it: it is returned in
    Default, not in Finding (Test-MtAnssiAdSchemaDefaultClass). What can be created below it is
    a finding of its own, since a class derived from computer is a parent here, so nothing is
    hidden.

    Returns Finding, Default (the default class, when it was seen), Unassessed (what
    ConvertTo-MtAnssiAdSchemaClassModel could not judge) and Reason, a sentence when the computer
    class was not returned, so that nothing can be judged.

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
        Finding = @(); Default = @(); Unassessed = $model.Unassessed; Reason = $null
    }
    if ($null -eq $model.Class['computer'].Chain) {
        $result.Reason = 'The schema did not return the computer class with its superclasses.'
        return $result
    }

    $target = @(Get-MtAnssiAdSchemaClassTarget -Model $model)
    $parent = @($model.Class.Keys | Where-Object {
            $model.Class[$_].Instantiable -and $model.Class[$_].Chain -contains 'computer' } |
            Sort-Object { $_ -ne 'computer' }, { $_ })
    $backward = @{}
    foreach ($name in $target) {
        $backward[$name] = Get-MtAnssiAdSchemaClassBackward -Model $model -Target $name
    }
    $seen = @{}
    $default = [System.Collections.Generic.List[object]]::new()
    $result.Finding = @(foreach ($name in $parent) {
            foreach ($item in Get-MtAnssiAdSchemaClassFinding -Model $model -Parent $name `
                    -Backward $backward) {
                if (Test-MtAnssiAdSchemaDefaultClass -Model $model -Finding $item) {
                    $default.Add($item)
                    continue
                }
                if ($seen.ContainsKey($item.Class)) { continue }
                $seen[$item.Class] = $true
                $item
            }
        })
    $result.Default = @($default | Select-Object -First 1)
    return $result
}
