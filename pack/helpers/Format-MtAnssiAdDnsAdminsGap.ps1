function Format-MtAnssiAdDnsAdminsGap {
    <#
    .SYNOPSIS
    Writes the sentence that says why members of DnsAdmins may be missing.

    .DESCRIPTION
    Members can be missing when a group walked hides some, when the primary group of an account
    was not read (it may be DnsAdmins), or when the SID of the group was not read, since the
    accounts that have it as primary group are found by its SID. Returns an empty string
    otherwise.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER Group
    The distinguished names of DnsAdmins and the groups nested in it.

    .PARAMETER Sid
    The SID of DnsAdmins, or empty when it was not read.

    .EXAMPLE
    Format-MtAnssiAdDnsAdminsGap -Privileged $privileged -Group $reach.Group -Sid $sid

    Returns '' or the sentence.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object] $Privileged,
        [Parameter(Mandatory)] [string[]] $Group,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Sid
    )

    $parts = @(
        Format-MtAnssiAdHiddenMemberGap -Privileged $Privileged -Group $Group
        if ($Privileged.UnknownPrimaryGroup -gt 0) {
            "$($Privileged.UnknownPrimaryGroup) users or computers have a primary group that " +
            'was not read'
        }
        if (-not $Sid) { 'the SID of the group was not read' }
    ).Where({ $_ })
    if ($parts.Count -eq 0) { return '' }
    return "The members of DnsAdmins may be incomplete: $($parts -join ', and ')."
}
