function Get-MtAnssiAdSidHistoryUnreadReason {
    <#
    .SYNOPSIS
    Returns the reason to skip a SID history test when a SID history could not be read, or nothing.

    .DESCRIPTION
    The collector returns the sIDHistory attribute of every user, computer and group as a list,
    empty when the attribute has no value. A null SidHistory, or a null object, means the value was
    not returned. A value that is not a SID, for example bytes the collector could not decode,
    cannot be checked. In both cases a SID history test cannot tell that the object is clean, so it
    asks this function before it passes and skips with the reason it returns.

    .PARAMETER Object
    Every user, computer and group that was collected.

    .PARAMETER Found
    The objects with a SID history, as returned by Get-MtAnssiAdSidHistoryObject.

    .EXAMPLE
    Get-MtAnssiAdSidHistoryUnreadReason -Object $all -Found $objects

    Returns $null when every SID history was read, otherwise a sentence with the number of objects.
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

    $sidPattern = '^S-1-\d+(-\d+)*$'
    $notReturned = 0
    foreach ($item in $Object) {
        if ($null -eq $item.SidHistory) { $notReturned++ }
    }
    $notSid = 0
    foreach ($item in $Found) {
        if (@($item.SidHistory -notmatch $sidPattern).Count -gt 0) { $notSid++ }
    }
    Write-Verbose "SID history not returned: $notReturned, with a value that is not a SID: $notSid"

    $unread = $notReturned + $notSid
    if ($unread -eq 0) {
        return $null
    }

    return "The SID history of $unread user, computer or group object(s) could not be read: " +
        'the domain controller did not return it, or it holds a value that is not a SID.'
}
