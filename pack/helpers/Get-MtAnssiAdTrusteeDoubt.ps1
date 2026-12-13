function Get-MtAnssiAdTrusteeDoubt {
    <#
    .SYNOPSIS
    Says why a principal outside the trusted set may be privileged after all, if it may.

    .DESCRIPTION
    Returns an empty string when it is certain that the principal is not privileged. What was
    not read about one object never casts doubt on another that it cannot concern, so the owner
    of an ordinary object cannot turn findings about others into doubts:

    - Every principal is in doubt when the members of a privileged group are not known at all.
    - A collected account is in doubt when its own primary group was not read, when it is in a
      group that may be Key Admins, or when a privileged group hides members and its own memberOf
      does not show otherwise (Get-MtAnssiAdMembershipDoubt).
    - A SID of the domain that was not collected may be a member that could not be identified, one
      whose SID was not read, or a member that a group hides.
    - A SID of another domain may be a member there, or an administrator of a forest root domain
      whose SID is not known.
    - Any other SID is a well-known one, and may only be a member under that SID or hidden.

    Accounts that stand for everybody (Test-MtAnssiAdBroadSid) are never in doubt. An account of
    a child domain in a group of the forest root is trusted when its memberOf shows it
    (Add-MtAnssiAdRootTrustee); when nothing shows it, it is not recognised.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .PARAMETER Sid
    The SID of the principal.

    .EXAMPLE
    Get-MtAnssiAdTrusteeDoubt -Context $context -Sid 'S-1-5-21-1-2-3-1105'

    Returns '' or the reason, which is not escaped.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [object] $Context,

        [Parameter(Mandatory)]
        [string] $Sid
    )

    if (Test-MtAnssiAdBroadSid -Sid $Sid) { return '' }
    $index, $gap = $Context.Privileged.Index, $Context.TrustGap
    $entry = $index.BySid[$Sid]
    if ($entry -and $index.UnknownPrimaryGroup.Contains($entry)) {
        return 'Its primary group was not read.'
    }
    $open = 'It may be a member of a group whose members were not read: '
    if ($gap.Open.Count -gt 0) { return $open + (Join-MtAnssiAdName -Name $gap.Open) }
    if ($entry) {
        if (-not $gap.System.ContainsKey($Sid)) {
            return Get-MtAnssiAdMembershipDoubt -Context $Context -Entry $entry
        }
        return 'It is in this group made by Windows, whose SID was not read and which may be ' +
        "Key Admins or Enterprise Key Admins: $($gap.System[$Sid])."
    }

    return Get-MtAnssiAdUncollectedDoubt -Context $Context -Sid $Sid
}
