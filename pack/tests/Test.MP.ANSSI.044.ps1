function Test-MtAnssiAdUserKerberosPreauthDisabled {
    <#
    .SYNOPSIS
    ANSSI-AD-044: Kerberos preauthentication should be required for user accounts.

    .DESCRIPTION
    Reports the user accounts, enabled or disabled, that do not require Kerberos preauthentication
    (DONT_REQ_PREAUTH, 0x400000). A disabled account is reported too: the flag stays on it and
    applies again as soon as the account is enabled. The result table shows the enabled state of
    each account. Computer accounts are not checked.

    The test is skipped when no user account is in the collected data. A user account whose flag
    was not returned cannot be assessed: the test fails when another account is reported, and is
    skipped otherwise. The enabled state is not needed for the verdict.

    Corresponds to the ANSSI Active Directory checkpoint vuln_kerberos_properties_preauth.

    .EXAMPLE
    Test-MtAnssiAdUserKerberosPreauthDisabled

    Returns $true when every user account requires preauthentication, $false when at least one
    does not, and $null when the test is skipped.

    .LINK
    https://maester.dev/docs/commands/Test-MtAnssiAdUserKerberosPreauthDisabled
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.044',
        Title = 'Kerberos preauthentication should be required for user accounts',
        Product = 'ad',
        Feature = 'users',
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

    $adState = Get-MtADDomainState -Categories @('Users')

    $missing = Get-MtAnssiAdMissingDataReason -State $adState -Name 'Users'
    if ($missing) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $missing
        return $null
    }

    $users = @($adState.Users)
    $unread = @(Get-MtAnssiAdIncompleteObject -InputObject $users `
            -Property 'DoesNotRequirePreAuth')
    $unreadNote = "$($unread.Count) of $($users.Count) user accounts could not be assessed: the " +
        'domain controller did not return their userAccountControl.'
    $withoutPreauth = @($users | Where-Object -Property DoesNotRequirePreAuth -EQ -Value $true)
    $disabled = @($withoutPreauth | Where-Object -Property Enabled -EQ -Value $false)
    Write-Verbose ("Accounts without preauthentication: $($withoutPreauth.Count), " +
        "unread: $($unread.Count)")

    if ($withoutPreauth.Count -eq 0) {
        if ($unread.Count -gt 0) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $unreadNote
            return $null
        }
        if ($users.Count -eq 0) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
                'No user account was collected: Maester may lack read access.')
            return $null
        }
        Add-MtTestResultDetail -Result 'No user account has Kerberos preauthentication disabled.'
        return $true
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject $withoutPreauth -Column ([ordered]@{
            'Account'           = { $_.SamAccountName }
            'Enabled'           = { $_.Enabled }
            'Password last set' = { Format-MtAnssiAdDate $_.PasswordLastSet }
            'Last logon'        = { Format-MtAnssiAdDate $_.LastLogonDate }
        })

    $result = "Found $($withoutPreauth.Count) user account(s) that do not require Kerberos " +
        "preauthentication, $($disabled.Count) of them disabled. An attacker can request a " +
        'ticket encrypted with the key of these accounts without knowing their password, then ' +
        'try to crack the password offline. A disabled account keeps the flag when it is ' +
        'enabled again.'
    if ($unread.Count -gt 0) { $result += " $unreadNote" }
    $result += "`n`n$table"

    Add-MtTestResultDetail -Result $result
    return $false
}
