function Format-MtAnssiAdSsoVerdict {
    <#
    .SYNOPSIS
    Decides and words the result for the accounts of Entra seamless single sign-on.

    .DESCRIPTION
    Fails when any account has a finding, and then also names what was not assessed. Otherwise
    skips when something was not assessed, and passes when nothing was. Returns Pass, Skip and
    Text, the result or the reason to skip, and Severity, the worst of the accounts (High or
    Medium; empty without a finding). A table lists the findings of the failing result.

    .PARAMETER Account
    The accounts of Get-MtAnssiAdSsoAccountFinding.

    .PARAMETER Clock
    The result of Read-MtAnssiAdDirectoryTime.

    .PARAMETER ReadNote
    The sentence on who read the directory.

    .PARAMETER Doubt
    The sentence on List Object mode, or empty. The account found may not be the only one: without
    a finding it makes the result a skip.

    .EXAMPLE
    Format-MtAnssiAdSsoVerdict -Account $accounts -Clock $clock -ReadNote $note
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object[]] $Account,
        [Parameter(Mandatory)] [object] $Clock,
        [Parameter(Mandatory)] [string] $ReadNote,
        [AllowEmptyString()] [string] $Doubt = ''
    )

    $time = $Clock.Time.ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture)
    $server = Get-MtSafeMarkdown ([string]$Clock.Server)
    $lines = [System.Collections.Generic.List[string]]::new()
    $rows = [System.Collections.Generic.List[object]]::new()
    $unassessed = 0
    $severity = if (@($Account | Where-Object Severity -EQ 'High').Count -gt 0) {
        'High' } else { 'Medium' }
    foreach ($item in $Account) {
        $parts = [System.Collections.Generic.List[string]]::new()
        if ($null -ne $item.AgeDays) { $parts.Add("password changed $($item.AgeDays) days ago") }
        $parts.AddRange([string[]]@($item.Note))
        foreach ($text in @($item.Unassessed)) { $parts.Add("$text, so it was not assessed") }
        $unassessed += @($item.Unassessed).Count
        $lines.Add("$(Get-MtSafeMarkdown $item.Name): $($parts -join '; ').")
        foreach ($finding in @($item.Finding)) {
            $rows.Add([pscustomobject]@{ Name = $item.Name; Finding = $finding })
        }
    }
    $details = "$($lines -join ' ') The age of a password is measured with the time of " +
        "$server ($time UTC). $Doubt $ReadNote".Replace('  ', ' ')
    if ($rows.Count -gt 0) {
        $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject $rows.ToArray() -Column (
            [ordered]@{ 'Account' = { $_.Name }; 'Finding' = { $_.Finding } })
        $head = "Found $($rows.Count) problem(s) on the account of Microsoft Entra seamless " +
            'single sign-on.'
        return [pscustomobject]@{ Pass = $false; Skip = $false; Severity = $severity
            Text = "$head $details`n`n$table" }
    }
    if ($unassessed + @($Doubt | Where-Object { $_ }).Count -gt 0) {
        return [pscustomobject]@{ Pass = $null; Skip = $true; Severity = ''; Text = $details }
    }
    $asked = 'The account of Microsoft Entra seamless single sign-on is as Microsoft asks.'
    return [pscustomobject]@{ Pass = $true; Skip = $false; Severity = ''; Text = "$asked $details" }
}
