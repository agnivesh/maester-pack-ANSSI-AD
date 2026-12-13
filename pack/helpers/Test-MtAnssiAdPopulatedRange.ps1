function Test-MtAnssiAdPopulatedRange {
    <#
    .SYNOPSIS
    Tells whether an entry holds values of an attribute under a name with a range.

    .DESCRIPTION
    Select-MtAnssiAdLdapRange returns nothing both when there is no range with values and when
    there are several, or one with a malformed name. This tells the two cases apart: $true means
    that the directory returned values that cannot be read safely. A range name without values
    does not count.

    .PARAMETER Entry
    The entry, as the directory returned it.

    .PARAMETER Name
    The attribute, without a range.

    .EXAMPLE
    Test-MtAnssiAdPopulatedRange -Entry $entry -Name member

    Returns $false for a group whose members came back without a range.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [object] $Entry,
        [Parameter(Mandatory)] [string] $Name
    )

    foreach ($attribute in $Entry.Attributes.AttributeNames) {
        if ($attribute -notlike "$Name;range=*") { continue }
        if (@($Entry.Attributes[[string]$attribute].GetValues([string])).Count -gt 0) {
            return $true
        }
    }
    return $false
}
