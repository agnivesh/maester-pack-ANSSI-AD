function Get-MtAnssiAdMemberListDoubt {
    <#
    .SYNOPSIS
    Says why the members of the privileged groups may not all be listed, apart from some members.

    .DESCRIPTION
    Takes what Get-MtAnssiAdPrivilegedAccount could not follow, leaves out the members the check
    has already placed (their own count is given apart), and keeps the groups whose members were
    not read, what the collected data lacks and List Object mode. Returns the sentence of
    Format-MtAnssiAdUnresolvedNote for what remains, or an empty string when nothing remains.
    The primary groups of the users do not matter here: they only reach accounts of the domain.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER Additional
    More members that could not be followed, with DistinguishedName, for the groups that the
    privileged list does not walk.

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
        [AllowEmptyCollection()] [object[]] $Additional = @()
    )

    $rest = @(@($Privileged.Unresolved) + @($Additional) |
            Where-Object { $_.DistinguishedName -notin $Placed })
    $open = $rest.Count -gt 0 -or @($Privileged.Gap).Count -gt 0 -or [bool]$Privileged.ListObjectGap
    $view = [pscustomobject]@{
        Complete = -not $open; Unresolved = $rest; UnknownPrimaryGroup = 0
        Gap = $Privileged.Gap; ListObjectGap = $Privileged.ListObjectGap
    }
    return Format-MtAnssiAdUnresolvedNote -Privileged $view
}
