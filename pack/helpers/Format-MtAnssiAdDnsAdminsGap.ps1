function Format-MtAnssiAdDnsAdminsGap {
    <#
    .SYNOPSIS
    Writes the sentence that says why members of DnsAdmins may be missing.

    .DESCRIPTION
    Members can be missing when a group walked hides some, when the primary group of an account
    was not read (it may be one of these groups), or when the SID of DnsAdmins or of a group
    nested in it was not read, since the accounts that have a group as primary group are found by
    its SID. Returns an empty string otherwise.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER Group
    The distinguished names of DnsAdmins and the groups nested in it.

    .EXAMPLE
    Format-MtAnssiAdDnsAdminsGap -Privileged $privileged -Group $reach.Group

    Returns '' or the sentence.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object] $Privileged,
        [Parameter(Mandatory)] [string[]] $Group
    )

    $bare = @($Group | ForEach-Object { $Privileged.Index.ByDn[$_] } |
            Where-Object { $_ -and -not $_.Sid })
    $parts = @(
        Format-MtAnssiAdHiddenMemberGap -Privileged $Privileged -Group $Group
        if ($Privileged.UnknownPrimaryGroup -gt 0) {
            "$($Privileged.UnknownPrimaryGroup) users or computers have a primary group that " +
            'was not read'
        }
        if ($bare.Count -gt 0) {
            "the SID of $($bare.Count) groups was not read " +
            "($(Format-MtAnssiAdAccountList -Account $bare))"
        }
    ).Where({ $_ })
    if ($parts.Count -eq 0) { return '' }
    return "The members of DnsAdmins may be incomplete: $($parts -join ', and ')."
}
