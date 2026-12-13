function Format-MtAnssiAdHiddenMemberGap {
    <#
    .SYNOPSIS
    Writes the clause that names the groups with members found only by memberOf.

    .DESCRIPTION
    Such a group does not list every member to the identity, so others may be missing. Returns an
    empty string when none of the groups has any; otherwise the number of these members and the
    names of the groups, at most ten (Format-MtAnssiAdAccountList).

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount, with HiddenCount and Index.

    .PARAMETER Group
    The distinguished names of the groups walked.

    .EXAMPLE
    Format-MtAnssiAdHiddenMemberGap -Privileged $privileged -Group $reach.Group

    Returns '' or the clause.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object] $Privileged,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [string[]] $Group
    )

    $count = 0
    $entries = foreach ($dn in $Group) {
        if ($Privileged.HiddenCount[$dn] -gt 0) {
            $count += $Privileged.HiddenCount[$dn]
            $Privileged.Index.ByDn[$dn]
        }
    }
    if ($count -eq 0) { return '' }
    return "$count members of the privileged groups were found only by their memberOf attribute " +
    "($(Format-MtAnssiAdAccountList -Account $entries)), so the groups may hide others"
}
