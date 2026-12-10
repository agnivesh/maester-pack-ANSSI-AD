function Get-MtAnssiAdSidHistoryUnreadReason {
    <#
    .SYNOPSIS
    Returns the reason to skip a SID history test when a SID history could not be read, or nothing.

    .DESCRIPTION
    The collector returns the sIDHistory attribute of every user, computer and group as a list,
    empty when the attribute has no value. A null SidHistory, or a null object, means the value was
    not returned. A value can be assessed when it is a domain SID S-1-5-21-a-b-c-rid or a SID that
    does not start with S-1-5-21, the forms Get-MtAnssiAdSidRisk classifies. Any other value cannot:
    text that is not a SID (for example bytes the collector could not decode), or a SID that starts
    with S-1-5-21 without having a relative identifier after three domain values. In both
    cases a SID history test cannot tell that the object is clean: it skips with the reason this
    function returns instead of passing, and adds the reason to a failure.

    .PARAMETER Object
    Every user, computer and group that was collected.

    .PARAMETER Found
    The objects with a SID history, as returned by Get-MtAnssiAdSidHistoryObject.

    .EXAMPLE
    Get-MtAnssiAdSidHistoryUnreadReason -Object $all -Found $objects

    Returns $null when every SID history was read and assessed, otherwise one sentence with the
    number of objects whose SID history was not returned and one with the number of values that
    could not be assessed, each only when the number is not zero.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Object,

        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Found
    )

    # The forms Get-MtAnssiAdSidRisk can classify: a domain SID with a relative identifier, or a
    # SID outside S-1-5-21.
    $assessable = '^S-1-5-21(-\d+){3}-\d+$|^S-1-(?!5-21(-|$))\d+(-\d+)*$'
    $notReturned = 0
    foreach ($item in $Object) {
        if ($null -eq $item.SidHistory) { $notReturned++ }
    }
    $notAssessed = 0
    foreach ($item in $Found) {
        $notAssessed += @(@($item.SidHistory) -notmatch $assessable).Count
    }
    Write-Verbose "SID history not returned: $notReturned, values not assessed: $notAssessed"

    $reasons = @()
    if ($notReturned -gt 0) {
        $reasons += "The SID history of $notReturned user, computer or group object(s) was not " +
            'returned by the domain controller.'
    }
    if ($notAssessed -gt 0) {
        $reasons += "$notAssessed SID history value(s) could not be assessed: they are not SIDs, " +
            'or they start with S-1-5-21 without being a domain SID with a relative identifier.'
    }
    if ($reasons.Count -eq 0) {
        return $null
    }

    return $reasons -join ' '
}
