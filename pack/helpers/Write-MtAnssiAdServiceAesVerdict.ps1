function Write-MtAnssiAdServiceAesVerdict {
    <#
    .SYNOPSIS
    Writes the result of ANSSI-AD-057 and returns its verdict.

    .DESCRIPTION
    Fails when an account of Get-MtAnssiAdServiceAccountAesSupport does not declare AES, with a
    table of those accounts. Otherwise skips when some values are not a number or Gap is not
    empty, and passes when every account declares AES or there is no service account.

    .PARAMETER Account
    The objects returned by Get-MtAnssiAdServiceAccountAesSupport.

    .PARAMETER Gap
    What else was not assessed, as text for the result. It must keep the test from passing.

    .PARAMETER ReadNote
    The sentence that says how the pack read the accounts.

    .EXAMPLE
    Write-MtAnssiAdServiceAesVerdict -Account $accounts -ReadNote $note

    Returns $true, $false or $null, after it adds the result detail.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Account,

        [string] $Gap = '',

        [Parameter(Mandatory)]
        [string] $ReadNote
    )

    $findings = @($Account | Where-Object { $_.SupportsAes -eq $false })
    $unassessed = @($Account | Where-Object { $null -eq $_.SupportsAes }).Count
    $gapText = $Gap.Trim()
    if ($unassessed -gt 0) {
        $gapText = ("$unassessed of $($Account.Count) service accounts could not be assessed: " +
            "their msDS-SupportedEncryptionTypes value is not a number. $gapText").Trim()
    }
    Write-Verbose "Service accounts: $($Account.Count), without AES: $($findings.Count)"

    if ($findings.Count -eq 0 -and $gapText) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            "$gapText $ReadNote")
        return $null
    }
    if ($findings.Count -eq 0) {
        $text = "All $($Account.Count) user accounts with a service principal name declare " +
        'support for Kerberos AES encryption.'
        if ($Account.Count -eq 0) {
            $text = 'No user account other than the krbtgt accounts of the key distribution ' +
            'center has a service principal name.'
        }
        Add-MtTestResultDetail -Result "$text $ReadNote"
        return $true
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable `
        -InputObject @($findings | Sort-Object -Property Name) `
        -Column ([ordered]@{
            'Account'                 = { $_.Name }
            'Enabled'                 = { $_.Enabled }
            'Service principal names' = { $_.ServicePrincipalName -join ', ' }
            'Encryption types'        = { ConvertTo-MtAnssiAdEncryptionTypeText $_.Types }
        })
    $note = if ($gapText) { " $gapText" } else { '' }
    Add-MtTestResultDetail -Result (
        "$($findings.Count) of $($Account.Count) user accounts with a service principal name do " +
        'not declare support for Kerberos AES encryption. The tickets issued to their services ' +
        'may use RC4, which exposes the password of the account to offline cracking.' +
        "$note $ReadNote`n`n$table")
    return $false
}
