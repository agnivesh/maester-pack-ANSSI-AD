function Get-MtAnssiAdMemberListDoubt {
    <#
    .SYNOPSIS
    Says why the members of the privileged groups may not all be listed, apart from some members.

    .DESCRIPTION
    Takes what Get-MtAnssiAdPrivilegedAccount could not follow, leaves out the members the check
    has already placed (their own count is given apart), and keeps the groups whose members were
    not read, what the collected data lacks and List Object mode. Returns the sentence of
    Format-MtAnssiAdUnresolvedNote for what remains, or an empty string when nothing remains.
    The primary groups of the users do not matter unless CountPrimaryGroup is given: they only
    reach accounts of the domain.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER Additional
    More members that could not be followed, with DistinguishedName, for the groups that the
    privileged list does not walk.

    .PARAMETER CountPrimaryGroup
    Counts the users and computers whose primary group was not read. A check that follows the
    primary groups of its own groups needs it.

    .PARAMETER Placed
    The distinguished names of the members the check has placed.

    .EXAMPLE
    Get-MtAnssiAdMemberListDoubt -Privileged $privileged -Placed $dns

    Returns '' or the sentence.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object] $Privileged,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [string[]] $Placed,
        [AllowEmptyCollection()] [object[]] $Additional = @(),
        [switch] $CountPrimaryGroup
    )

    $rest = @(@($Privileged.Unresolved) + @($Additional) |
            Where-Object { $_.DistinguishedName -notin $Placed })
    $unknown = 0
    if ($CountPrimaryGroup) { $unknown = [int]$Privileged.UnknownPrimaryGroup }
    $open = $rest.Count -gt 0 -or $unknown -gt 0 -or @($Privileged.Gap).Count -gt 0 -or
    [bool]$Privileged.ListObjectGap
    $view = [pscustomobject]@{
        Complete = -not $open; Unresolved = $rest; UnknownPrimaryGroup = $unknown
        Gap = $Privileged.Gap; ListObjectGap = $Privileged.ListObjectGap
    }
    return Format-MtAnssiAdUnresolvedNote -Privileged $view
}
