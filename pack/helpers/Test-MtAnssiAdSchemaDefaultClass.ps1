function Test-MtAnssiAdSchemaDefaultClass {
    <#
    .SYNOPSIS
    Says whether a finding of Find-MtAnssiAdSchemaClassBelowComputer is the default of Windows.

    .DESCRIPTION
    Microsoft ships msDS-GroupManagedServiceAccount, a subclass of computer, with computer among
    its possible superiors (schema of Windows Server 2012 and later). Every parent that
    Find-MtAnssiAdSchemaClassBelowComputer walks is computer or derives from it, so a finding of
    that class is the default of Windows whatever the parent, provided that computer is a
    possible superior of the class, its own or inherited. Names are compared without regard to
    case. What can be created below the class is a finding of its own, because the class is a
    parent too, and a class that is not derived from computer and can hold the account has its
    own finding, so leaving the class out hides nothing. Any other class is not the default.

    .PARAMETER Model
    The model returned by ConvertTo-MtAnssiAdSchemaClassModel.

    .PARAMETER Finding
    One finding, with Class.

    .EXAMPLE
    Test-MtAnssiAdSchemaDefaultClass -Model $model -Finding $finding

    Returns $true for the default class and nothing else.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [pscustomobject] $Model,

        [Parameter(Mandatory)]
        [pscustomobject] $Finding
    )

    if ($Finding.Class -ine 'msDS-GroupManagedServiceAccount') { return $false }
    $chain = @($Model.Class[$Finding.Class.ToLowerInvariant()].Chain)
    $superior = @($chain | ForEach-Object { $Model.Class[$_].Superior })
    return $superior -contains 'computer'
}
