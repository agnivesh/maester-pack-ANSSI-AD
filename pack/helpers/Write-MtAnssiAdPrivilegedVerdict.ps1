function Write-MtAnssiAdPrivilegedVerdict {
    <#
    .SYNOPSIS
    Writes the result of a check of the privileged accounts and returns its verdict.

    .DESCRIPTION
    Fails when there is a finding, with a table of the accounts: Account, Type, Enabled, the
    columns of the check, and the privileged groups that reach the account. Otherwise skips when
    some accounts could not be assessed or the list of privileged accounts may be incomplete
    (Format-MtAnssiAdUnresolvedNote), and passes when neither is the case. Every result ends
    with the note of the pack's read, and SearchNote.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER Finding
    The privileged accounts that break the rule.

    .PARAMETER Unassessed
    The number of accounts in scope whose value was not read.

    .PARAMETER Total
    The number of accounts in scope.

    .PARAMETER Text
    A hashtable with Scope (such as 'privileged accounts'), Unread (why an account could not be
    assessed), Pass and Fail (the sentences of the verdict) and, optional, Skip (a sentence to
    start the reason with when the test is skipped).

    .PARAMETER Column
    The columns of the check, as for ConvertTo-MtAnssiAdMarkdownTable.

    .PARAMETER Severity
    Optional Maester severity for the test result ('Critical', 'High', 'Medium', 'Low', 'Info').

    .PARAMETER LeadTable
    Optional markdown table shown before the findings table of a failure.

    .EXAMPLE
    Write-MtAnssiAdPrivilegedVerdict -Privileged $p -Finding $f -Unassessed 0 -Total 3 `
        -Text $text -Column $column

    Returns $true, $false or $null, after it adds the result detail.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [object] $Privileged,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Finding,
        [Parameter(Mandatory)] [int] $Unassessed,
        [Parameter(Mandatory)] [int] $Total,
        [Parameter(Mandatory)] [hashtable] $Text,
        [System.Collections.IDictionary] $Column = [ordered]@{},
        [ValidateSet('Critical', 'High', 'Medium', 'Low', 'Info', '')]
        [string] $Severity = '',
        [AllowEmptyString()] [string] $LeadTable = ''
    )

    $gaps = [System.Collections.Generic.List[string]]::new()
    if ($Unassessed -gt 0) {
        $gaps.Add("$Unassessed of $Total $($Text.Scope) could not be assessed: $($Text.Unread).")
    }
    $note = Format-MtAnssiAdUnresolvedNote -Privileged $Privileged
    if ($note) { $gaps.Add($note) }
    $gaps.Add("$($Privileged.ReadNote) $($Privileged.SearchNote)".Trim())
    $tail = $gaps -join ' '

    if ($Finding.Count -eq 0 -and $gaps.Count -gt 1) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            "$($Text.Skip) $tail".Trim())
        return $null
    }
    $severityParam = @{}
    if ($Severity) { $severityParam['Severity'] = $Severity }
    if ($Finding.Count -eq 0) {
        Add-MtTestResultDetail @severityParam -Result "$($Text.Pass) $tail"
        return $true
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable `
        -InputObject @($Finding | Sort-Object -Property { $_.Item.SamAccountName }) `
        -Column (Get-MtAnssiAdPrivilegedColumn -Column $Column)
    $lead = if ($LeadTable) { "$LeadTable`n`n" } else { '' }
    Add-MtTestResultDetail @severityParam -Result "$($Text.Fail) $tail`n`n$lead$table"
    return $false
}
