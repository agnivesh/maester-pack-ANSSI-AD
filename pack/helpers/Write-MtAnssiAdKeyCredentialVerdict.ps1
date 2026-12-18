function Write-MtAnssiAdKeyCredentialVerdict {
    <#
    .SYNOPSIS
    Writes the result of the key credential check and returns its verdict.

    .DESCRIPTION
    Fails when a value is a finding, with a table of the findings, and gives the other doubts.
    Otherwise skips when something was not assessed or the list of privileged accounts may be
    incomplete (Format-MtAnssiAdUnresolvedNote), and passes when not. Every result lists the
    values that are explained, says how many other objects hold a key credential, and states
    that a search cannot show whether the identity may read the attribute.

    .PARAMETER Judgement
    The result of Get-MtAnssiAdKeyCredentialJudgement.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER Doubt
    The sentences of other gaps: the device lookup that failed, and List Object mode.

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
    $limit = 'Domain-joined devices running Windows 10 or Windows Server 2016 and later ' +
        'register a key for their own computer account, so a domain controller may hold one. ' +
        'A search on an attribute shows nothing for an object whose attribute the identity ' +
        'cannot read, so this result cannot show that the identity may read it.'
    $listed = ''
    if (@($Judgement.Listed).Count -gt 0) {
        $listed = "`n`nExplained values:`n`n" + (ConvertTo-MtAnssiAdMarkdownTable `
                -InputObject @($Judgement.Listed) -Column $column)
    }

    if (@($Judgement.Finding).Count -gt 0) {
        $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject @($Judgement.Finding) `
            -Column $column
        Add-MtTestResultDetail -Result ("Found $(@($Judgement.Finding).Count) key credential(s) " +
            'that the directory cannot explain on privileged accounts or domain controllers. ' +
            'Whoever holds the private key of such a value can sign in as the account ' +
            "(shadow credentials), but a value can also be legitimate. $other$limit $tail" +
            "`n`n$table$listed")
        return $false
    }
    if ($gaps.Count -gt 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "$other$limit $tail"
        return $null
    }
    Add-MtTestResultDetail -Result ('Every key credential on a privileged account or domain ' +
        "controller is explained. $other$limit $tail$listed")
    return $true
}
