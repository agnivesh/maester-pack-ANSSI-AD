function Test-MtAnssiAdPasswordAge {
    <#
    .SYNOPSIS
    ANSSI-AD-082: Accounts should change their password at least every 3 years.

    .DESCRIPTION
    Reports the user and computer accounts, enabled or disabled, whose password was set more than
    3 years ago (pwdLastSet). Trust accounts and managed service accounts are included when
    Maester returns them. A disabled account is reported too, as ANSSI does not exclude it. The
    result table shows the type, the enabled state and the date of each account, the oldest
    first.

    ANSSI lists this point as a warning of grade 1, not as a vulnerability. Privileged accounts
    are a vulnerability, which test MP.ANSSI.021 reports.

    The test is skipped when the users or the computers were not returned, or none was. An account
    without a password date cannot be assessed: Maester gives no date when it could not read
    pwdLastSet. An account whose pwdLastSet is 0 (never set, or to be changed at next logon, as
    the disabled Guest account) does not have a password older than 3 years: the pack reads these
    accounts itself, and they do not block a pass; the result gives their number. The test fails
    when another account is reported, and is skipped otherwise. So it is in List Object mode, in
    which an account can be hidden. The verdict does not need the enabled state.

    Corresponds to the ANSSI Active Directory warning warning_password_change.

    .EXAMPLE
    Test-MtAnssiAdPasswordAge

    Returns $true when every account changed its password in the last 3 years, $false when at
    least one did not, and $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.082.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.082',
        Title = 'Accounts should change their password at least every 3 years',
        Product = 'ad',
        Feature = 'account-security',
        Area = 'identity-lifecycle',
        ResourceType = 'User',
        Severity = 'Medium',
        UserImpact = 'Medium',
        ImplementationCost = 'Medium',
        Mitre = 'T1078',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $categories = @('Users', 'Computers')
    $adState = Get-MtADDomainState -Categories ($categories + 'Configuration')

    $reason = Get-MtAnssiAdEmptyDataReason -State $adState -Name $categories
    if ($reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $reason
        return $null
    }

    $candidates = @(Get-MtAnssiAdOldPasswordAccount -User $adState.Users `
            -Computer $adState.Computers -Before ([datetime]::UtcNow.AddYears(-3)))
    $old = @($candidates | Where-Object -Property Assessed -EQ -Value $true)
    $context = Get-MtAnssiAdReadContext -State $adState
    $gap = Get-MtAnssiAdPasswordDateGap -Evidence $adState.ProtocolEvidence `
        -Account @($candidates | Where-Object -Property Assessed -EQ -Value $false) `
        -SafeIdentity $context.SafeIdentity
    $listObject = Get-MtAnssiAdListObjectGap -State $adState
    $note = Format-MtAnssiAdPasswordDateNote -Gap $gap -Context $context `
        -ListObject $listObject -Total (@($adState.Users).Count + @($adState.Computers).Count)
    $disabled = @($old | Where-Object -Property Enabled -EQ -Value $false)

    if ($old.Count -eq 0 -and ($gap.Unread -gt 0 -or $listObject.Gap)) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $note
        return $null
    }
    if ($old.Count -eq 0) {
        Add-MtTestResultDetail -Result (
            "No user or computer account has a password older than 3 years. $note".Trim())
        return $true
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable `
        -InputObject @($old | Sort-Object -Property PasswordLastSet) `
        -Column ([ordered]@{
            'Type'              = { $_.Type }
            'Account'           = { $_.Name }
            'Enabled'           = { $_.Enabled }
            'Password last set' = { Format-MtAnssiAdDate $_.PasswordLastSet }
            'Last logon'        = { Format-MtAnssiAdDate $_.LastLogonDate }
        })
    Add-MtTestResultDetail -Result ("Found $($old.Count) account(s) that have not changed " +
        "their password for more than 3 years, $($disabled.Count) of them disabled. A password " +
        'that stays the same gives an attacker who got it a lasting access. ANSSI lists this ' +
        "as a warning, not as a vulnerability. $note`n`n$table")
    return $false
}
