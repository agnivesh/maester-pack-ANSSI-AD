function Write-MtAnssiAdMemberVerdict {
    <#
    .SYNOPSIS
    Writes the result of a check of the members of the privileged groups and returns its verdict.

    .DESCRIPTION
    Fails when there is a finding, with a table of the members. Otherwise skips when members could
    not be assessed or the list of members may be incomplete, and passes when neither is the case.
    Every result ends with the note of the pack's read, and SearchNote.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER Finding
    The members that break the rule.

    .PARAMETER Unassessed
    The members the check could not judge.

    .PARAMETER Doubt
    The sentence of Get-MtAnssiAdMemberListDoubt, or an empty string.

    .PARAMETER Text
    A hashtable with Pass and Fail (the sentences of the verdict), Unread (what a member that was
    not assessed is lacking, after its number) and, optional, Skip (a sentence to start the
    reason with when the test is skipped).

    .PARAMETER Column
    The columns of the table, as for ConvertTo-MtAnssiAdMarkdownTable.

    .EXAMPLE
    Write-MtAnssiAdMemberVerdict -Privileged $p -Finding $f -Unassessed @() -Doubt '' `
        -Text $text -Column $column

    Returns $true, $false or $null, after it adds the result detail.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [object] $Privileged,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Finding,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Unassessed,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Doubt,
        [Parameter(Mandatory)] [hashtable] $Text,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Column
    )

    $gaps = [System.Collections.Generic.List[string]]::new()
    if ($Unassessed.Count -gt 0) {
        $names = @($Unassessed | Select-Object -First 5 | ForEach-Object {
                Get-MtSafeMarkdown ([string]$_.DistinguishedName) }) -join '; '
        $gaps.Add("$($Unassessed.Count) $($Text.Unread), such as $names.")
    }
    if ($Doubt) { $gaps.Add($Doubt) }
    $gaps.Add("$($Privileged.ReadNote) $($Privileged.SearchNote)".Trim())
    $tail = $gaps -join ' '

    if ($Finding.Count -eq 0 -and $gaps.Count -gt 1) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            "$($Text.Skip) $tail".Trim())
        return $null
    }
    if ($Finding.Count -eq 0) {
        Add-MtTestResultDetail -Result "$($Text.Pass) $tail"
        return $true
    }
    $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject $Finding -Column $Column
    Add-MtTestResultDetail -Result "$($Text.Fail) $tail`n`n$table"
    return $false
}
