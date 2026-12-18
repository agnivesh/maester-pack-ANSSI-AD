function Get-MtAnssiAdDmsaParent {
    <#
    .SYNOPSIS
    Finds where the schema lets a delegated managed service account be created.

    .DESCRIPTION
    Looks for the class msDS-DelegatedManagedServiceAccount in the model of
    ConvertTo-MtAnssiAdSchemaClassModel. A class inherits the possible superiors of its
    superclasses (Microsoft, "Characteristics of Object Classes"), so the places are those of the
    whole chain up to top. Returns Status and Parent. Status is Found, Absent (the model has no
    such class, or it is defunct or cannot have objects) or Unknown (a superclass is missing, so
    the places cannot be told: never Absent). Parent holds the lower case names of the classes
    whose objects can hold a dMSA, each once, sorted.

    .PARAMETER Model
    The model returned by ConvertTo-MtAnssiAdSchemaClassModel.

    .EXAMPLE
    Get-MtAnssiAdDmsaParent -Model $model

    Returns Found and container, domainDNS and organizationalUnit for a Windows Server 2025 schema.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [pscustomobject] $Model
    )

    $name = 'msds-delegatedmanagedserviceaccount'
    $none = [pscustomobject]@{ Status = 'Absent'; Parent = [string[]]@() }
    if (-not $Model.Class.ContainsKey($name) -or -not $Model.Class[$name].Instantiable) {
        return $none
    }
    $chain = $Model.Class[$name].Chain
    if ($null -eq $chain) {
        $none.Status = 'Unknown'
        return $none
    }
    $parent = @($chain | ForEach-Object { $Model.Class[$_].Superior } | Where-Object { $_ } |
            Sort-Object -Unique)
    return [pscustomobject]@{ Status = 'Found'; Parent = [string[]]$parent }
}
