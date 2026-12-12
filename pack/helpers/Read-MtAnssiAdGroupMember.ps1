function Read-MtAnssiAdGroupMember {
    <#
    .SYNOPSIS
    Reads a group found by its SID with the pack's own search, or says why it was not read.

    .DESCRIPTION
    Wraps Get-MtAnssiAdGroupMember for the tests that judge the members of a built-in group.
    Returns Group (the group and its members, or $null), Unread, IsIncomplete, Note and Reason.

    Unread holds the members held in the domain whose SID was not read (the identity may lack
    read access to them). IsIncomplete is $true when there are any, or when the group does not list
    every member to the identity (its HiddenCount): a test that finds nothing wrong cannot pass
    then. Note is a markdown-safe text for the result: what is missing
    (Format-MtAnssiAdMemberGap), and how and as whom the group was read.

    Reason is a markdown-safe sentence to skip the test with when Group is $null:

    - Maester returned no details of its connection (no state, or no ProtocolEvidence);
    - the read failed: the error, on one line (Format-MtAnssiAdReadFailure);
    - no group has the SID: every domain holds the built-in groups, so the identity may lack read
      access;
    - with VerifyEmpty, the group shows no member and Confirm-MtAnssiAdEmptyGroup does not accept
      it as empty. Group is then $null. When it does, Note starts with its note.

    Each reason names the identity that read and ends with the note about a credential Maester
    was given, if any.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .PARAMETER Sid
    The SID of the group.

    .PARAMETER Name
    The group as the reason names it, for example
    'the Pre-Windows 2000 Compatible Access group (S-1-5-32-554)'.

    .PARAMETER VerifyEmpty
    Accept a group that shows no member only when the identity can read group membership.

    .EXAMPLE
    $read = Read-MtAnssiAdGroupMember -State $adState -Sid 'S-1-5-32-554' -Name $name

    Returns the group in $read.Group, or the reason to skip in $read.Reason.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $State,

        [Parameter(Mandatory)]
        [string] $Sid,

        [Parameter(Mandatory)]
        [string] $Name,

        [switch] $VerifyEmpty
    )

    $result = [pscustomobject]@{
        Group = $null; Unread = @(); IsIncomplete = $false; Note = $null; Reason = $null }
    $result.Reason = Get-MtAnssiAdMissingDataReason -State $State -Name 'ProtocolEvidence'
    if ($result.Reason) { return $result }

    $context = Get-MtAnssiAdReadContext -State $State
    try {
        $result.Group = Get-MtAnssiAdGroupMember -Evidence $State.ProtocolEvidence -Sid $Sid
    } catch {
        $result.Reason = (Format-MtAnssiAdReadFailure -Subject "The members of $Name" `
                -ErrorRecord $_ -SafeIdentity $context.SafeIdentity) + $context.CredentialNote
        return $result
    }
    if ($null -eq $result.Group) {
        $result.Reason = "The pack, reading as $($context.SafeIdentity), found no group with the " +
        "SID of $Name. Every domain holds it: the identity may lack read access." +
        $context.CredentialNote
        return $result
    }
    $check = $null
    if ($VerifyEmpty -and @($result.Group.Member).Count -eq 0) {
        $check = Confirm-MtAnssiAdEmptyGroup -State $State -Name $Name
        $result.Reason = $check.Reason
    }
    if ($result.Reason) {
        $result.Group = $null
        return $result
    }

    $result.Unread = @($result.Group.Member |
            Where-Object { $null -eq $_.Sid -and $_.IsInDomain })
    $gap = Format-MtAnssiAdMemberGap -HiddenCount $result.Group.HiddenCount `
        -UnreadCount $result.Unread.Count
    $result.IsIncomplete = $gap -ne ''
    $result.Note = "$($check.Note)$gap" + (Format-MtAnssiAdReadNote -Context $context `
            -Subject 'The group and its members')
    return $result
}
