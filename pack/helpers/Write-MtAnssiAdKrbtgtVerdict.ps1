function Write-MtAnssiAdKrbtgtVerdict {
    <#
    .SYNOPSIS
    Writes the result of ANSSI-AD-069 and returns its verdict.

    .DESCRIPTION
    Fails when an account of Get-MtAnssiAdRodcKrbtgt is an orphan, with a table of the orphans.
    Otherwise skips when some user names were not read, since one of them could be an orphan,
    and passes when none was left unread.

    .PARAMETER Account
    The krbtgt_ accounts returned by Get-MtAnssiAdRodcKrbtgt.

    .PARAMETER Unread
    The number of users whose account name was not read.

    .PARAMETER UnreadText
    The sentence that says how many users were not assessed.

    .PARAMETER ReadNote
    The sentence that says how the pack read the links, or empty when it did not read them.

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
        [AllowEmptyString()]
        [string] $ReadNote
    )

    $orphans = @($Account | Where-Object { $_.IsOrphan })
    Write-Verbose "RODC krbtgt accounts: $($Account.Count), orphans: $($orphans.Count)"
    $unreadNote = if ($Unread -gt 0) { " $UnreadText" } else { '' }
    $readNote = if ($ReadNote) { " $ReadNote" } else { '' }

    if ($orphans.Count -eq 0 -and $Unread -gt 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "$UnreadText$readNote"
        return $null
    }
    if ($orphans.Count -eq 0) {
        $text = "All $($Account.Count) krbtgt_ accounts are linked to a computer account."
        if ($Account.Count -eq 0) {
            $text = 'The domain has no krbtgt_ account of a read-only domain controller.'
        }
        Add-MtTestResultDetail -Result "$text$readNote"
        return $true
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable `
        -InputObject @($orphans | Sort-Object -Property Name) `
        -Column ([ordered]@{
            'Account'           = { $_.Name }
            'Enabled'           = { $_.Enabled }
            'Created'           = { Format-MtAnssiAdDate $_.Created }
            'Password last set' = { Format-MtAnssiAdDate $_.PasswordLastSet }
        })
    Add-MtTestResultDetail -Result (
        "$($orphans.Count) of $($Account.Count) krbtgt_ accounts are not linked to a computer " +
        'account. They are left over from read-only domain controllers that were removed and ' +
        "can be deleted after a check.$unreadNote$readNote`n`n$table")
    return $false
}
