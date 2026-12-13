function Read-MtAnssiAdObjectOwner {
    <#
    .SYNOPSIS
    Reads the owners of the objects of the domain with the pack's own search, or says why not.

    .DESCRIPTION
    Wraps Search-MtAnssiAdObjectOwner for the check of object owners. Returns Object (every
    object read, or $null), DomainSid, ForestRootSid, Unread (the objects whose owner cannot be
    judged: Get-MtAnssiAdUnreadOwner), Note and Reason.

    Note is a markdown-safe sentence for the result: how and as whom the owners were read
    (Format-MtAnssiAdReadNote), after the number of objects not assessed and the number left out
    as BitLocker data (Format-MtAnssiAdBitLockerNote) when there are any.
    Reason is a markdown-safe sentence to skip the test with when Object is $null:

    - Maester returned no domain or no details of its connection, or the domain SID was not read;
    - the read failed: the error, on one line (Format-MtAnssiAdReadFailure);
    - no object was found whose class was read: every domain holds users and groups, so the
      identity may lack read access.

    A reason that follows a read names the identity and ends with the note about a credential
    Maester was given, if any.

    .PARAMETER State
    The state returned by Get-MtADDomainState, with the Domain and Trusts categories.

    .PARAMETER Now
    The current date in UTC, from which the 7 days are counted.

    .EXAMPLE
    $read = Read-MtAnssiAdObjectOwner -State $adState -Now $now

    Returns the objects in $read.Object, or the reason to skip in $read.Reason.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $State,

        [Parameter(Mandatory)]
        [datetime] $Now
    )

    $result = [pscustomobject]@{
        Object = $null; DomainSid = $null; ForestRootSid = $null; Unread = @(); Note = $null
        Reason = $null
    }
    $result.Reason = Get-MtAnssiAdMissingDataReason -State $State -Name 'Domain', 'ProtocolEvidence'
    if ($result.Reason) { return $result }
    $result.DomainSid = Get-MtAnssiAdDomainSid -Domain $State.Domain
    if (-not $result.DomainSid) {
        $result.Reason = 'The SID of the domain was not read: the expected owners are found by it.'
        return $result
    }

    $context = Get-MtAnssiAdReadContext -State $State
    $subject = 'The users, computers, groups, organizational units and GPOs'
    try {
        $search = Search-MtAnssiAdObjectOwner -Evidence $State.ProtocolEvidence
    } catch {
        $result.Reason = (Format-MtAnssiAdReadFailure -Subject $subject -ErrorRecord $_ `
                -SafeIdentity $context.SafeIdentity) + $context.CredentialNote
        return $result
    }
    $objects = @($search.Object)
    $leftOut = Format-MtAnssiAdBitLockerNote -Count $search.BitLockerCount
    $known = @($objects | Where-Object { -not $_.ClassHidden })
    if ($known.Count -eq 0) {
        $result.Reason = "The pack, reading as $($context.SafeIdentity), found no user, group, " +
        'organizational unit or GPO. Every domain holds them: the identity may lack read access.' +
        " $leftOut".TrimEnd() + $context.CredentialNote
        return $result
    }

    $result.Object = $objects
    $owner = Get-MtAnssiAdUnreadOwner -State $State -Object $objects -Now $Now
    $result.ForestRootSid = $owner.ForestRootSid
    $result.Unread = $owner.Unread
    $readNote = Format-MtAnssiAdReadNote -Subject "$subject ($($known.Count))" -Context $context
    $result.Note = $owner.Note + $leftOut + $readNote
    return $result
}
