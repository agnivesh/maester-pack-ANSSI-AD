function Test-MtAnssiAdSchemaDefaultClass {
    <#
    .SYNOPSIS
    Says whether a finding of Find-MtAnssiAdSchemaClassBelowComputer is the default of Windows.

    .DESCRIPTION
    Microsoft ships msDS-GroupManagedServiceAccount, a subclass of computer, with computer among
    its possible superiors (schema of Windows Server 2012 and later). The finding is that default
    when its class is that class and its path starts at computer, so that the class can be
    created directly below computer. Anything that can be created below the class, a user or
    another class, is a finding of its own, because the class is a parent too
    (Find-MtAnssiAdSchemaClassBelowComputer), so leaving the class out hides nothing. Any other
    class is not the default. Names are compared without regard to case.

    .PARAMETER Finding
    One finding, with Class, Target and Path.

    .EXAMPLE
    Test-MtAnssiAdSchemaDefaultClass -Finding $finding

    Returns $true for the default class and nothing else.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [pscustomobject] $Finding
    )

    $start = "computer > $($Finding.Class)"
    return $Finding.Class -ieq 'msDS-GroupManagedServiceAccount' -and
    ($Finding.Path -ieq $start -or $Finding.Path -ilike "$start > *")
}
