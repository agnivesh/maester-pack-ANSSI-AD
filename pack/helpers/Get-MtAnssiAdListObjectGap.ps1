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
    did not return the configuration, so that the mode is unknown, and Note, a sentence for the
    result when the configuration holds no value of dSHeuristics: it has none by default, but
    an attribute that the identity cannot read looks the same. Both are empty otherwise.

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
        $result.Gap = 'Maester did not return the configuration, so List Object mode (third ' +
        'character of dSHeuristics) may be on. An object can then be hidden from the search ' +
        'without a trace.'
        return $result
    }
    $value = [string]$State.Configuration.DsHeuristics
    if (-not $value) {
        $result.Note = 'The attribute dSHeuristics returned no value, as in a default domain. If ' +
        'it is set but not readable, List Object mode may be on, and an object could then be ' +
        'hidden from the search without a trace.'
    } elseif ($value -match '^..1') {
        $result.Gap = 'List Object mode is on (third character of dSHeuristics): where the ' +
        'identity lacks the List Contents right on a container, whoever controls an object in ' +
        'it can hide it, and the search returns no sign of it. More objects may exist.'
    }
    return $result
}
