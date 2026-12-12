function Measure-MtAnssiAdUnknownPrimaryUser {
    <#
    .SYNOPSIS
    Counts the users that only the pack read and whose primary group was not read.

    .DESCRIPTION
    Any of them could be privileged through its primary group, so the list of privileged accounts
    may be incomplete. The users that Maester collected are left out: the index already counts
    them (UnknownPrimaryGroup of Get-MtAnssiAdDirectoryIndex), and so are those already among the
    unresolved members. A user that only the pack read and
    whose primary group is known is handled by Get-MtAnssiAdUncollectedMember.

    .PARAMETER Result
    The result object of Get-MtAnssiAdPrivilegedAccount, with Index, PrimaryGroup and
    Unresolved.

    .EXAMPLE
    Measure-MtAnssiAdUnknownPrimaryUser -Result $result

    Returns the number of users.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory)]
        [object] $Result
    )

    $count = 0
    $groupId = 0
    $reported = @($Result.Unresolved | ForEach-Object { $_.DistinguishedName })
    foreach ($dn in $Result.PrimaryGroup.Keys) {
        if ($Result.Index.ByDn.ContainsKey($dn) -or $dn -in $reported) { continue }
        if (-not [int]::TryParse([string]$Result.PrimaryGroup[$dn], [ref]$groupId)) { $count++ }
    }
    return $count
}
