function Format-MtAnssiAdEmptyNestedNote {
    <#
    .SYNOPSIS
    Names the nested groups that show no member and were taken as empty.

    .DESCRIPTION
    Neither the member attribute of these groups nor a search for memberOf returned a member. They
    are most likely empty, but a restriction that hides both cannot be told from that, and the
    note says so. A group that is the primary group of an account (Domain Users) is not empty and
    is left out. Returns an empty string when there are none; otherwise the note, with at most
    ten names (Format-MtAnssiAdAccountList).

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount, with NoMember and Index.

    .PARAMETER Group
    The distinguished names of the groups walked.

    .PARAMETER Root
    The distinguished names of the groups the walk started from: they are not named here.

    .EXAMPLE
    Format-MtAnssiAdEmptyNestedNote -Privileged $privileged -Group $reach.Group -Root $rootDn

    Returns '' or the note.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object] $Privileged,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [string[]] $Group,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [string[]] $Root
    )

    $entries = @(foreach ($dn in $Group) {
            $entry = $Privileged.Index.ByDn[$dn]
            $isPrimary = $Privileged.Index.ByPrimaryGroup.ContainsKey([string]$entry.Sid)
            if ($dn -notin $Root -and $Privileged.NoMember.Contains($dn) -and -not $isPrimary) {
                $entry
            }
        })
    if ($entries.Count -eq 0) { return '' }
    return "$($entries.Count) nested groups returned no member and were taken as empty " +
    "($(Format-MtAnssiAdAccountList -Account $entries)): a restriction on reading their members " +
    'would go unnoticed. '
}
