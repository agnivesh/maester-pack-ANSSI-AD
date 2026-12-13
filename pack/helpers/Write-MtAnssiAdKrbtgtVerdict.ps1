function Write-MtAnssiAdKrbtgtVerdict {
    <#
    .SYNOPSIS
    Writes the result of ANSSI-AD-069 and returns its verdict.

    .DESCRIPTION
    Fails when an account of Get-MtAnssiAdRodcKrbtgt is an orphan, with a table of the orphans.
    Otherwise skips when Gap is set, since an account could then be an orphan, and passes when it
    is empty.

    .PARAMETER Account
    The krbtgt_ accounts of Read-MtAnssiAdRodcKrbtgt.

    .PARAMETER ReadNote
    The sentences that say which source missed an account, and how the pack read.

    .PARAMETER Gap
    The sentences that keep the check from passing (Format-MtAnssiAdKrbtgtGap and
    Get-MtAnssiAdListObjectGap), or empty. They are named with a finding too.

    .EXAMPLE
    Write-MtAnssiAdKrbtgtVerdict -Account $accounts -ReadNote $note -Gap $gap

    Returns $true, $false or $null, after it adds the result detail.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Account,

        [Parameter(Mandatory)]
        [string] $ReadNote,

        [AllowEmptyString()]
        [string] $Gap = ''
    )

    $orphans = @($Account | Where-Object { $_.IsOrphan })
    Write-Verbose "RODC krbtgt accounts: $($Account.Count), orphans: $($orphans.Count)"
    $tail = "$Gap $ReadNote".Trim()

    if ($orphans.Count -eq 0 -and $Gap) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $tail
        return $null
    }
    if ($orphans.Count -eq 0) {
        $text = "All $($Account.Count) krbtgt_ accounts are linked to a read-only domain " +
        'controller.'
        if ($Account.Count -eq 0) {
            $text = "Maester and the pack's own search found no krbtgt_ account of a read-only " +
            'domain controller.'
        }
        Add-MtTestResultDetail -Result (
            "$text One that neither Maester nor the pack can read would go unnoticed. $ReadNote")
        return $true
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable `
        -InputObject @($orphans | Sort-Object -Property Name) `
        -Column ([ordered]@{
            'Account'           = { $_.Name }
            'Enabled'           = { if ($null -eq $_.Enabled) { 'Not read' } else { $_.Enabled } }
            'Created'           = { Format-MtAnssiAdDate $_.Created -NullText 'Not read' }
            'Password last set' = {
                Format-MtAnssiAdDate $_.PasswordLastSet -NullText 'Never or not read'
            }
            'Linked by'         = { $_.Holder -join '; ' }
        })
    Add-MtTestResultDetail -Result (
        "$($orphans.Count) of $($Account.Count) krbtgt_ accounts are not linked to a read-only " +
        'domain controller. They are left over from read-only domain controllers that were ' +
        'removed and can be deleted after a check. An account named under Linked by is not a ' +
        "read-only domain controller: its link is wrong or forged. $tail`n`n$table")
    return $false
}
