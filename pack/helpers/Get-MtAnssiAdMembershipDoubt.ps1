function Get-MtAnssiAdMembershipDoubt {
    <#
    .SYNOPSIS
    Says why a collected principal may be in a privileged group that does not show it.

    .DESCRIPTION
    Matters only when a privileged group hides members, or holds a member whose SID was not read
    or that may be a hidden group (Get-MtAnssiAdBlindMember). Without such a gap nothing about the
    principal's other groups can make it privileged.

    The membership of the principal, read from its own side, then decides
    (Get-MtAnssiAdOwnMembership). It is in doubt when it, or a group above it, names the hidden
    group; when it is not known which groups it is in; and, if members or a whole group are
    hidden, when its memberOf returned nothing.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .PARAMETER Entry
    The entry of the principal in the index of Get-MtAnssiAdDirectoryIndex.

    .EXAMPLE
    Get-MtAnssiAdMembershipDoubt -Context $context -Entry $entry

    Returns '' or the reason, which is not escaped.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [object] $Context,

        [Parameter(Mandatory)]
        [object] $Entry
    )

    $gap = $Context.TrustGap
    $unlisted = @($gap.Blind) + @($gap.Hiding)
    $hidden = $unlisted + @($gap.NoSid)
    if ($hidden.Count -eq 0) { return '' }
    try {
        $own = Get-MtAnssiAdOwnMembership -Entry $Entry -Context $Context
    } catch {
        $message = ConvertTo-MtAnssiAdOneLine -Text $_.Exception.Message -MaxLength 200
        return "Its groups could not be read ($message), so it may be in: " +
        (Join-MtAnssiAdName -Name $hidden)
    }
    $named = @($gap.Blind | Where-Object { $_ -in $own.Group })
    if ($named.Count -gt 0) {
        return 'It belongs to this member of a privileged group, which was not collected: ' +
        (Join-MtAnssiAdName -Name $named)
    }
    if ($own.Known -and ($own.Shown -or $unlisted.Count -eq 0)) { return '' }
    return 'Its primary group, its memberOf attribute or a group above it was not returned in ' +
    "full, so it may be in one of these: $(Join-MtAnssiAdName -Name $hidden)"
}
