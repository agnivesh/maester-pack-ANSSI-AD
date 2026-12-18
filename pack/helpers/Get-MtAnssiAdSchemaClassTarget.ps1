function Get-MtAnssiAdSchemaClassTarget {
    <#
    .SYNOPSIS
    Returns the classes whose objects must not be created below a computer object.

    .DESCRIPTION
    The classes that ANSSI-AD-089 protects: user, computer, groupPolicyContainer and every
    instantiable class derived from user or groupPolicyContainer, such as inetOrgPerson.
    Computer is derived from user. A class whose superclasses are not known is not returned: the
    caller counts it as not assessed.

    .PARAMETER Model
    The model returned by ConvertTo-MtAnssiAdSchemaClassModel.

    .EXAMPLE
    Get-MtAnssiAdSchemaClassTarget -Model $model

    Returns lower case class names.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)]
        [pscustomobject] $Model
    )

    $name = foreach ($key in $Model.Class.Keys) {
        $chain = $Model.Class[$key].Chain
        if ($Model.Class[$key].Instantiable -and
            ($chain -contains 'user' -or $chain -contains 'grouppolicycontainer')) {
            $key
        }
    }
    return [string[]]@($name)
}
