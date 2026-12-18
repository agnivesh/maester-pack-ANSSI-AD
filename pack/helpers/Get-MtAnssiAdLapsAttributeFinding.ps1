function Get-MtAnssiAdLapsAttributeFinding {
    <#
    .SYNOPSIS
    Splits LAPS password attributes into exposed, protected and not assessed.

    .DESCRIPTION
    An attribute is protected when bit 0x80 (confidential) is set in its searchFlags: then a
    reader needs an extended right on the object, not just read access, to see its value. An
    attribute without the bit is exposed. Two cases are not assessed and never pass: searchFlags
    was not returned or is not a number, and a base schema attribute (systemFlags has 0x10),
    where Microsoft documents that the bit is ignored, so its absence proves nothing either way.
    A systemFlags that was not returned counts as 0: extension attributes often have none.

    Returns Exposed, Protected and Unassessed, each a list of the rows given, and Unassessed rows
    have a Reason.

    .PARAMETER Row
    The rows of Read-MtAnssiAdLapsAttribute.

    .EXAMPLE
    Get-MtAnssiAdLapsAttributeFinding -Row $read.Row

    Returns Exposed, Protected and Unassessed.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Row
    )

    $confidential = 0x80
    $baseSchema = 0x10
    $exposed = [System.Collections.Generic.List[object]]::new()
    $protected = [System.Collections.Generic.List[object]]::new()
    $unassessed = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $Row) {
        if ($null -eq $item.SearchFlags) {
            $unassessed.Add($item)
            $item | Add-Member -NotePropertyName Reason -NotePropertyValue (
                'searchFlags was not returned or is not a number') -Force
        } elseif (($item.SearchFlags -band $confidential) -ne 0) {
            $protected.Add($item)
        } elseif (($item.SystemFlags -band $baseSchema) -ne 0) {
            $unassessed.Add($item)
            $item | Add-Member -NotePropertyName Reason -NotePropertyValue (
                'a base schema attribute (systemFlags has 0x10), where the directory ignores ' +
                'the bit') -Force
        } else {
            $exposed.Add($item)
        }
    }
    return [pscustomobject]@{
        Exposed    = $exposed.ToArray()
        Protected  = $protected.ToArray()
        Unassessed = $unassessed.ToArray()
    }
}
