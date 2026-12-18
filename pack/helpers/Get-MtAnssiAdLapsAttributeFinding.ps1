function Get-MtAnssiAdLapsAttributeFinding {
    <#
    .SYNOPSIS
    Splits LAPS password attributes into exposed, protected and not assessed.

    .DESCRIPTION
    An attribute is protected when bit 0x80 (confidential) is set in its searchFlags: then a
    reader needs an extended right on the object, not just read access, to see its value. An
    attribute without the bit is exposed. searchFlags that was not returned or is not a number is
    not assessed and never passes.

    A base schema attribute (systemFlags has 0x10) needs both readings. Microsoft documents that
    a base schema attribute cannot be marked confidential, which means the directory may ignore
    the bit there. If it ignores the bit, the attribute is exposed with and without it. If it
    honours the bit, the attribute is exposed without it and protected with it. So without the
    bit it is exposed in both readings, and is a finding (its Note says that an administrator
    cannot set the bit on a base attribute). With the bit it is not assessed: no source settles
    which reading holds. A systemFlags that was not returned counts as 0: extension attributes
    often have none.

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
        } elseif (($item.SystemFlags -band $baseSchema) -ne 0) {
            if (($item.SearchFlags -band $confidential) -ne 0) {
                $unassessed.Add($item)
                $item | Add-Member -NotePropertyName Reason -NotePropertyValue (
                    'a base schema attribute (systemFlags has 0x10): the directory may ignore ' +
                    'the bit') -Force
            } else {
                $exposed.Add($item)
                $item | Add-Member -NotePropertyName Base -NotePropertyValue $true -Force
            }
        } elseif (($item.SearchFlags -band $confidential) -ne 0) {
            $protected.Add($item)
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
