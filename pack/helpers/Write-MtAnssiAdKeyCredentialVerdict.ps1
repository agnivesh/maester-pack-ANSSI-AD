function Write-MtAnssiAdKeyCredentialVerdict {
    <#
    .SYNOPSIS
    Writes the result of the key credential check and returns its verdict.

    .DESCRIPTION
    Fails when a value is a finding, with a table of the findings, and gives the other doubts.
    Otherwise skips when something was not assessed or the list of privileged accounts may be
    incomplete (Format-MtAnssiAdUnresolvedNote), and passes when not. Every result lists the
    values that are only listed (the directory holds nothing that tells them from a planted key,
    and the result says so), and says how many other objects hold a key credential.

    .PARAMETER Judgement
    The result of Get-MtAnssiAdKeyCredentialJudgement.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER Doubt
    The sentences of other gaps: the device lookup that failed, List Object mode, and a read
    access that is not proven.

    .PARAMETER OutsideCount
    The number of objects with a key credential that were not judged.

    .PARAMETER ReadNote
    The sentence on who read the directory.

    .EXAMPLE
    Write-MtAnssiAdKeyCredentialVerdict -Judgement $j -Privileged $p -Doubt @() `
        -OutsideCount 0 -ReadNote $note
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [object] $Judgement,
        [Parameter(Mandatory)] [object] $Privileged,
        [AllowEmptyCollection()] [string[]] $Doubt = @(),
        [int] $OutsideCount = 0,
        [Parameter(Mandatory)] [string] $ReadNote
    )

    $column = [ordered]@{
        'Account' = { $_.Name }; 'Kind' = { $_.Role }; 'Usage' = { $_.Usage }
        'Source' = { $_.Source }; 'Device' = { $_.Device }
        'Created' = { Format-MtAnssiAdDate $_.Created }; 'Why' = { $_.Why }
    }
    $unassessed = @($Judgement.Unassessed)
    $gaps = @(@($Doubt) + @(Format-MtAnssiAdUnresolvedNote -Privileged $Privileged) |
            Where-Object { $_ })
    if ($unassessed.Count -gt 0) {
        $names = $unassessed | ForEach-Object { "$(Get-MtSafeMarkdown $_.Name) ($($_.Why))" }
        $gaps = @("$($unassessed.Count) key credential(s) could not be assessed: " +
            "$($names -join '; ').") + $gaps
    }
    $tail = @("$($Privileged.ReadNote) $($Privileged.SearchNote)".Trim(), $ReadNote)
    $tail = (@($gaps) + $tail | Where-Object { $_ }) -join ' '
    $other = ''
    if ($OutsideCount -gt 0) {
        $other = "$OutsideCount other object(s) hold a key credential and were not judged: " +
            'they are not privileged accounts or domain controllers, and Windows Hello for ' +
            'Business and registered devices write the attribute on ordinary accounts. '
    }
    $listedCount = @($Judgement.Listed).Count
    $total = $listedCount + @($Judgement.Finding).Count + @($Judgement.Unassessed).Count
    $limit = 'Domain-joined devices running Windows 10 or Windows Server 2016 and later ' +
        'register a key for their own computer account, so a domain controller may hold one.'
    if ($listedCount -gt 0) {
        $limit += " $listedCount of $total key credential(s) are only listed: for them the " +
            'directory holds nothing that separates a legitimate key from a planted one, so ' +
            'the result is a note about them and not a verdict.'
    }
    $listed = ''
    if (@($Judgement.Listed).Count -gt 0) {
        $listed = "`n`nListed values:`n`n" + (ConvertTo-MtAnssiAdMarkdownTable `
                -InputObject @($Judgement.Listed) -Column $column)
    }

    if (@($Judgement.Finding).Count -gt 0) {
        $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject @($Judgement.Finding) `
            -Column $column
        Add-MtTestResultDetail -Result ("Found $(@($Judgement.Finding).Count) key credential(s) " +
            'on privileged accounts that the directory cannot explain. Whoever holds the ' +
            'private key of such a value can sign in as the account (shadow credentials). ' +
            "$other$limit $tail" +
            "`n`n$table$listed")
        return $false
    }
    if ($gaps.Count -gt 0) {
        Add-MtTestResultDetail -SkippedBecause Custom `
            -SkippedCustomReason "$other$limit $tail$listed"
        return $null
    }
    Add-MtTestResultDetail -Result ('No key credential on a privileged account or domain ' +
        "controller is a finding. $other$limit $tail$listed")
    return $true
}
