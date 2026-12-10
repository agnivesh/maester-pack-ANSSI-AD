function Get-MtAnssiAdIncompleteObject {
    <#
    .SYNOPSIS
    Returns the objects of a collection that lack a value the test needs.

    .DESCRIPTION
    A property that is $null on a directory object cannot be told apart from an attribute that
    could not be read. A test that coerced it ($null -eq $false, [int]$null) would judge an object
    it never saw, so it asks this function for the objects it cannot assess and reports them.

    An object is returned when it is $null, or when one of the named properties is missing from
    it or is $null. False, 0 and empty text are values and do not make an object incomplete.

    .PARAMETER InputObject
    The objects to inspect, for example the Users collection of the AD state.

    .PARAMETER Property
    The names of the properties the verdict needs.

    .EXAMPLE
    Get-MtAnssiAdIncompleteObject -InputObject $adState.Users -Property 'Enabled'

    Returns the users whose Enabled flag was not collected, in the order of the input.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [AllowNull()]
        [object[]] $InputObject,

        [Parameter(Mandatory)]
        [string[]] $Property
    )

    foreach ($item in $InputObject) {
        if ($null -eq $item) {
            Write-Output $null
            continue
        }
        $absent = @($Property | Where-Object {
                $found = $item.PSObject.Properties[$_]
                $null -eq $found -or $null -eq $found.Value
            })
        if ($absent.Count -gt 0) {
            Write-Output $item
        }
    }
}
