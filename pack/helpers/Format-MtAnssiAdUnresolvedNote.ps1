function Format-MtAnssiAdUnresolvedNote {
    <#
    .SYNOPSIS
    Writes the sentence that says why the list of privileged accounts may be incomplete.

    .DESCRIPTION
    Returns an empty string when the list is complete. Otherwise names the number of members of
    the privileged groups that could not be followed (objects of another domain or forest, foreign
    security principals, groups whose members were not read), up to three of them, escaped for
    markdown, the number of users and computers whose primary group was not read, and what the
    collected data lacks (Gap) or may hide (ListObjectGap). Members found by memberOf are in the
    list and judged; the note says that accounts missing from the list were not.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .EXAMPLE
    Format-MtAnssiAdUnresolvedNote -Privileged $privileged

    Returns '' or the sentence.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [object] $Privileged
    )

    if ($Privileged.Complete) { return '' }
    $parts = [System.Collections.Generic.List[string]]::new()
    $unresolved = @($Privileged.Unresolved)
    if ($unresolved.Count -gt 0) {
        $names = @($unresolved | Select-Object -First 3 |
                ForEach-Object { Get-MtSafeMarkdown ([string]$_.DistinguishedName) }) -join '; '
        $parts.Add("$($unresolved.Count) members of the privileged groups could not be " +
            'followed (not among the objects Maester collected, such as those of another ' +
            'domain, a group whose members were not read, or an object that hides its class), ' +
            "such as $names")
    }
    if ($Privileged.UnknownPrimaryGroup -gt 0) {
        $parts.Add("$($Privileged.UnknownPrimaryGroup) users or computers have a primary group " +
            'that was not read')
    }
    foreach ($gap in $Privileged.Gap) { $parts.Add($gap) }
    $cause = if ($parts.Count -gt 0) { ": $($parts -join ', and ')" }
    $sentence = @("The list of privileged accounts may be incomplete$cause.",
        $Privileged.ListObjectGap, 'Accounts missing from the list were not assessed.')
    return @($sentence | Where-Object { $_ }) -join ' '
}
