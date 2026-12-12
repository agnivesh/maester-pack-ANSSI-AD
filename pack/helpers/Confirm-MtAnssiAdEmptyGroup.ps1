function Confirm-MtAnssiAdEmptyGroup {
    <#
    .SYNOPSIS
    Tells whether a group that shows no member can be accepted as empty.

    .DESCRIPTION
    Active Directory returns an attribute the identity cannot read as if it did not exist
    (MS-ADTS 3.1.1.4.3), so an identity that cannot read group membership sees every group empty.
    To tell the two apart, the members of the built-in Users group (S-1-5-32-545) are read in the
    same way, as the same identity. It has members by default, is in CN=Builtin and is not
    protected by AdminSDHolder (Microsoft, "Active Directory security groups"), so the ordinary
    permissions apply to it. When it shows a member, the identity can read group membership.

    A read restriction on the empty group alone is not noticed: the note says so.

    Returns Note and Reason, both markdown-safe. Note is the text for the result when the group is
    accepted as empty, $null otherwise. Reason is the text to skip the test with when Users shows
    no member, is not found or cannot be read, $null otherwise. It names the identity.

    Call it only for a group whose member attribute and memberOf search both returned nothing.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .PARAMETER Name
    The empty group as the reason names it, for example
    'the Pre-Windows 2000 Compatible Access group (S-1-5-32-554)'.

    .EXAMPLE
    $check = Confirm-MtAnssiAdEmptyGroup -State $adState -Name $name

    Returns the note in $check.Note, or the reason to skip in $check.Reason.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $State,

        [Parameter(Mandatory)]
        [string] $Name
    )

    $result = [pscustomobject]@{ Note = $null; Reason = $null }
    $users = 'the built-in Users group (S-1-5-32-545)'
    $context = Get-MtAnssiAdReadContext -State $State
    $problem = 'that group was not found.'
    try {
        $group = Get-MtAnssiAdGroupMember -Evidence $State.ProtocolEvidence -Sid 'S-1-5-32-545'
        $count = @($group.Member | Where-Object { $_ }).Count
        if ($group) { $problem = 'that group shows none either.' }
    } catch {
        $count = 0
        $problem = Format-MtAnssiAdReadFailure -Subject 'the members of that group' `
            -ErrorRecord $_ -SafeIdentity $context.SafeIdentity
    }

    if ($count -gt 0) {
        $result.Note = "The group shows no member. It was accepted as empty because $users shows " +
        "members to the same identity: $count. A read restriction on this group alone would not " +
        'be noticed. '
        return $result
    }
    $result.Reason = "The pack, reading as $($context.SafeIdentity), found no member of $Name. " +
    "An empty group is accepted only when $users shows a member to the same identity, and " +
    "$problem The identity may lack read access to group membership." + $context.CredentialNote
    return $result
}
