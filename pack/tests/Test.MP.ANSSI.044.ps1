function Test-MtAnssiAdUserKerberosPreauthDisabled {
    <#
    .SYNOPSIS
    ANSSI-AD-044: Kerberos preauthentication should be required for every account.

    .DESCRIPTION
    Reports the user and computer accounts, enabled or disabled, that do not require Kerberos
    preauthentication (DONT_REQ_PREAUTH, 0x400000). A disabled account is reported too: the flag
    stays on it and applies again as soon as the account is enabled. The result table shows the
    type and the enabled state of each account.

    The test is skipped when the users or the computers were not returned, or none was. An account
    whose flag was not returned cannot be assessed: the test fails when another account is
    reported, and is skipped otherwise. The enabled state is not needed for the verdict.

    Corresponds to the ANSSI Active Directory checkpoint vuln_kerberos_properties_preauth.

    .EXAMPLE
    Test-MtAnssiAdUserKerberosPreauthDisabled

    Returns $true when every account requires preauthentication, $false when at least one
    does not, and $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.044.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.044',
        Title = 'Kerberos preauthentication should be required for every account',
        Product = 'ad',
        Feature = 'account-security',
        Area = 'authentication',
        ResourceType = 'User',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1558.004',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdUserKerberosPreauthDisabled'

    $categories = @('Users', 'Computers')
    $adState = Get-MtADDomainState -Categories ($categories + 'Configuration')

    $reason = Get-MtAnssiAdEmptyDataReason -State $adState -Name $categories
    if ($reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $reason
        return $null
    }

    $candidates = @(Get-MtAnssiAdPreauthDisabledAccount -User $adState.Users `
            -Computer $adState.Computers)
    $withoutPreauth = @($candidates | Where-Object -Property Assessed -EQ -Value $true)
    $unread = $candidates.Count - $withoutPreauth.Count
    $total = @($adState.Users).Count + @($adState.Computers).Count
    $unreadNote = "$unread of $total user and computer accounts could not be assessed: the " +
        'domain controller did not return their userAccountControl.'
    $disabled = @($withoutPreauth | Where-Object -Property Enabled -EQ -Value $false)
    Write-Verbose "Accounts without preauthentication: $($withoutPreauth.Count), unread: $unread"

    if ($withoutPreauth.Count -eq 0) {
        if ($unread -gt 0) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $unreadNote
            return $null
        }
        return Write-MtAnssiAdListPass -State $adState -Result (
            'No user or computer account has Kerberos preauthentication disabled.')
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject $withoutPreauth -Column ([ordered]@{
            'Type'              = { $_.Type }
            'Account'           = { $_.Name }
            'Enabled'           = { $_.Enabled }
            'Password last set' = { Format-MtAnssiAdDate $_.PasswordLastSet }
            'Last logon'        = { Format-MtAnssiAdDate $_.LastLogonDate }
        })

    $result = "Found $($withoutPreauth.Count) account(s) that do not require Kerberos " +
        "preauthentication, $($disabled.Count) of them disabled. An attacker can request a " +
        'ticket encrypted with the key of these accounts without knowing their password, then ' +
        'try to crack the password offline. A disabled account keeps the flag when it is ' +
        'enabled again.'
    if ($unread -gt 0) { $result += " $unreadNote" }
    $result += " $(Get-MtAnssiAdListObjectNote -State $adState)`n`n$table"

    Add-MtTestResultDetail -Result $result
    return $false
}
