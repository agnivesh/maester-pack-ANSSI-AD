function Test-MtAnssiAdReversiblePassword {
    <#
    .SYNOPSIS
    ANSSI-AD-083: No account should store its password with reversible encryption.

    .DESCRIPTION
    Reports the user and computer accounts, enabled or disabled, that have the
    ENCRYPTED_TEXT_PWD_ALLOWED flag (0x80) in userAccountControl. Anyone with administrator
    rights on a domain controller can turn the stored password of such an account back into
    clear text. A disabled account is reported too: the flag stays on it. The result table
    shows the type and the enabled state of each account.

    ANSSI lists this point as a warning of grade 3, not as a vulnerability. Privileged accounts
    with the flag are a vulnerability, which test MP.ANSSI.063 reports.

    The test is skipped when the users or the computers were not returned, or none was. An
    account whose userAccountControl was not returned cannot be assessed: the test fails when
    another account is reported, and is skipped otherwise. So it is in List Object mode, in
    which an account can be hidden. The verdict does not need the enabled state.

    Corresponds to the ANSSI Active Directory warning warning_reversible_password.

    .EXAMPLE
    Test-MtAnssiAdReversiblePassword

    Returns $true when no account stores its password with reversible encryption, $false when
    at least one does, and $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.083.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.083',
        Title = 'No account should store its password with reversible encryption',
        Product = 'ad',
        Feature = 'account-security',
        Area = 'authentication',
        ResourceType = 'User',
        Severity = 'Low',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'T1003.006',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdReversiblePassword'

    $categories = @('Users', 'Computers')
    $adState = Get-MtADDomainState -Categories ($categories + 'Configuration')

    $reason = Get-MtAnssiAdEmptyDataReason -State $adState -Name $categories
    if ($reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $reason
        return $null
    }

    $candidates = @(Get-MtAnssiAdReversiblePasswordAccount -User $adState.Users `
            -Computer $adState.Computers)
    $reversible = @($candidates | Where-Object -Property Assessed -EQ -Value $true)
    $unread = $candidates.Count - $reversible.Count
    $total = @($adState.Users).Count + @($adState.Computers).Count
    $unreadNote = if ($unread -gt 0) {
        "$unread of $total user and computer accounts could not be assessed: the domain " +
        'controller did not return their userAccountControl.'
    }
    $listObject = Get-MtAnssiAdListObjectGap -State $adState
    $note = @($unreadNote, $listObject.Gap, $listObject.Note | Where-Object { $_ }) -join ' '
    $disabled = @($reversible | Where-Object -Property Enabled -EQ -Value $false)
    Write-Verbose "Accounts with reversible encryption: $($reversible.Count), unread: $unread"

    if ($reversible.Count -eq 0 -and ($unread -gt 0 -or $listObject.Gap)) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $note
        return $null
    }
    if ($reversible.Count -eq 0) {
        Add-MtTestResultDetail -Result (
            "No user or computer account stores its password with reversible encryption. $note")
        return $true
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject $reversible -Column ([ordered]@{
            'Type'              = { $_.Type }
            'Account'           = { $_.Name }
            'Enabled'           = { $_.Enabled }
            'Password last set' = { Format-MtAnssiAdDate $_.PasswordLastSet }
            'Last logon'        = { Format-MtAnssiAdDate $_.LastLogonDate }
        })

    Add-MtTestResultDetail -Result ("Found $($reversible.Count) account(s) that store their " +
        "password with reversible encryption, $($disabled.Count) of them disabled. Anyone with " +
        'administrator rights on a domain controller can read the clear-text password of these ' +
        "accounts. ANSSI lists this as a warning, not as a vulnerability. $note`n`n$table")
    return $false
}
