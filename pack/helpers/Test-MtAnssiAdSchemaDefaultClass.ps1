function Test-MtAnssiAdSchemaDefaultClass {
    <#
    .SYNOPSIS
    Says whether a finding of Find-MtAnssiAdSchemaClassBelowComputer is the default of Windows.

    .DESCRIPTION
    Microsoft ships msDS-GroupManagedServiceAccount, a subclass of computer, with computer among
    its possible superiors (schema of Windows Server 2012 and later). The finding is that default
    when its class is that class and its path starts at computer, so that the class can be
    created directly below computer, or at the class itself: the class derives from computer, so
    it may also be created below its own objects. Anything that can be created below the class, a user or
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

    $class = $Finding.Class
    $start = @("computer > $class", "$class > $class")
    return $class -ieq 'msDS-GroupManagedServiceAccount' -and
    ($Finding.Path -in $start -or $Finding.Path -ilike "computer > $class > *" -or
    $Finding.Path -ilike "$class > $class > *")
}
