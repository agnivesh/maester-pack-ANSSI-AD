function Format-MtAnssiAdEmptyNestedNote {
    <#
    .SYNOPSIS
    Names the nested groups that show no member.

    .DESCRIPTION
    Neither the member attribute of these groups nor a search for memberOf returned a member. They
    are most likely empty, but a restriction that hides both cannot be told from that, and the
    note says so. A group that is the primary group of an account (such as Domain Users) is not
    empty, but it can hide other members in the same way: it is named apart, as a group of which
    only these accounts were found. Returns an empty string when there are no such groups;
    otherwise the note, with at most ten names of each kind (Format-MtAnssiAdAccountList).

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

    $silent = @(foreach ($dn in $Group) {
            if ($dn -notin $Root -and $Privileged.NoMember.Contains($dn)) {
                $Privileged.Index.ByDn[$dn]
            }
        })
    $byPrimary = $Privileged.Index.ByPrimaryGroup
    $empty = @($silent | Where-Object { -not $byPrimary.ContainsKey([string]$_.Sid) })
    $primary = @($silent | Where-Object { $byPrimary.ContainsKey([string]$_.Sid) })
    $note = ''
    if ($empty.Count -gt 0) {
        $note = "$($empty.Count) nested groups returned no member and were taken as empty " +
        "($(Format-MtAnssiAdAccountList -Account $empty)): a restriction on reading their " +
        'members would go unnoticed. '
    }
    if ($primary.Count -gt 0) {
        $note += "$($primary.Count) nested groups returned no member; only accounts that have " +
        "them as primary group were found ($(Format-MtAnssiAdAccountList -Account $primary)). "
    }
    return $note
}
