function Get-MtAnssiAdListObjectGap {
    <#
    .SYNOPSIS
    Says whether an object may have been hidden from a search without a trace.

    .DESCRIPTION
    An object is visible to whoever has the List Contents right on its container. In List Object
    mode, which the third character of dSHeuristics turns on with the value 1, a reader without
    that right sees only the objects that grant it the List Object right (MS-ADTS 5.1.3.3.6).
    Whoever controls one object can then hide that object alone, and a search returns no sign of
    it. An object read by its name is safe from this: it is reported as not found.

    Returns Gap, the sentence that must keep a check from passing when the mode is on or Maester
    did not return the configuration, so that the mode is unknown, and Note, which is empty when
    dSHeuristics is unset (the default) or readable and not set to List Object mode.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Configuration category.

    .EXAMPLE
    $listObject = Get-MtAnssiAdListObjectGap -State $adState

    Returns the sentence in $listObject.Gap when the mode is on.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $State
    )

    $result = [pscustomobject]@{ Gap = ''; Note = '' }
    if ($null -eq $State.Configuration) {
        $result.Gap = 'Maester did not return the Configuration partition, so List Object mode ' +
        '(dSHeuristics) could not be checked and hidden objects cannot be ruled out.'
        return $result
    }
    $value = [string]$State.Configuration.DsHeuristics
    if ($value -match '^..1') {
        $result.Gap = 'List Object mode is enabled (dSHeuristics). Visibility can depend on ' +
        'the List Object right on both the object and its container, so objects may be hidden ' +
        'from search results.'
    }
    return $result
}
