function Write-MtAnssiAdKrbtgtVerdict {
    <#
    .SYNOPSIS
    Writes the result of ANSSI-AD-069 and returns its verdict.

    .DESCRIPTION
    Fails when an account of Get-MtAnssiAdRodcKrbtgt is an orphan, with a table of the orphans.
    Otherwise skips when some user names were not read, since one of them could be an orphan, or
    when Gap is set, and passes when none was left unread.

    .PARAMETER Account
    The krbtgt_ accounts of Read-MtAnssiAdRodcKrbtgt.

    .PARAMETER Unread
    The number of users whose account name was not read.

    .PARAMETER UnreadText
    The sentence that says how many users were not assessed.

    .PARAMETER ReadNote
    The sentences that say which source missed an account, and how the pack read.

    .PARAMETER Gap
    The sentence of Get-MtAnssiAdListObjectGap that keeps the check from passing, or empty: an
    account may then be hidden. It is named with a finding too.

    .EXAMPLE
    Write-MtAnssiAdKrbtgtVerdict -Account $accounts -Unread 0 -UnreadText $text -ReadNote $note

    Returns $true, $false or $null, after it adds the result detail.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Account,

        [Parameter(Mandatory)]
        [int] $Unread,

        [Parameter(Mandatory)]
        [string] $UnreadText,

        [Parameter(Mandatory)]
        [string] $ReadNote,

        [AllowEmptyString()]
        [string] $Gap = ''
    )

    $orphans = @($Account | Where-Object { $_.IsOrphan })
    Write-Verbose "RODC krbtgt accounts: $($Account.Count), orphans: $($orphans.Count)"
    $open = @(if ($Unread -gt 0) { $UnreadText }; if ($Gap) { $Gap }) -join ' '
    $tail = "$open $ReadNote".Trim()

    if ($orphans.Count -eq 0 -and $open) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $tail
        return $null
    }
    if ($orphans.Count -eq 0) {
        $text = "All $($Account.Count) krbtgt_ accounts are linked to a computer account."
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
        })
    Add-MtTestResultDetail -Result (
        "$($orphans.Count) of $($Account.Count) krbtgt_ accounts are not linked to a computer " +
        'account. They are left over from read-only domain controllers that were removed and ' +
        "can be deleted after a check. $tail`n`n$table")
    return $false
}
