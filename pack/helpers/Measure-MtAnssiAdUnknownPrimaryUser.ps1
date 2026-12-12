function Measure-MtAnssiAdUnknownPrimaryUser {
    <#
    .SYNOPSIS
    Counts the users that only the pack read and whose primary group was not read.

    .DESCRIPTION
    Any of them could be privileged through its primary group, so the list of privileged accounts
    may be incomplete. The users that Maester collected are left out: the index already counts
    them (UnknownPrimaryGroup of Get-MtAnssiAdDirectoryIndex). A user that only the pack read and
    whose primary group is known is handled by Get-MtAnssiAdUncollectedMember.

    .PARAMETER Result
    The result object of Get-MtAnssiAdPrivilegedAccount, with Index and PrimaryGroup.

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
    foreach ($dn in $Result.PrimaryGroup.Keys) {
        if ($Result.Index.ByDn.ContainsKey($dn)) { continue }
        if (-not [int]::TryParse([string]$Result.PrimaryGroup[$dn], [ref]$groupId)) { $count++ }
    }
    return $count
}
