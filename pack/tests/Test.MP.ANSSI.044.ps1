function Test-MtAnssiAdUserKerberosPreauthDisabled {
    <#
    .SYNOPSIS
    ANSSI-AD-044: Kerberos preauthentication should be required for enabled accounts.

    .DESCRIPTION
    Reports the enabled user accounts that do not require Kerberos preauthentication
    (DONT_REQ_PREAUTH, 0x400000). Disabled accounts are ignored: the key distribution center does
    not answer for them.

    The test is skipped when no enabled user account is in the collected data. A user account
    whose enabled state or flag was not returned cannot be assessed: the test fails when another
    account is reported, and is skipped otherwise.

    Corresponds to the ANSSI Active Directory checkpoint vuln_kerberos_properties_preauth.

    .EXAMPLE
    Test-MtAnssiAdUserKerberosPreauthDisabled

    Returns $true when every enabled account requires preauthentication, $false when at least one
    does not, and $null when the test is skipped.

    .LINK
    https://maester.dev/docs/commands/Test-MtAnssiAdUserKerberosPreauthDisabled
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.044',
        Title = 'Kerberos preauthentication should be required for enabled accounts',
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
            -Property 'Enabled', 'DoesNotRequirePreAuth' | Where-Object { $_.Enabled -ne $false })
    $unreadNote = "$($unread.Count) of $($users.Count) user accounts could not be assessed: the " +
        'domain controller did not return their userAccountControl.'
    $enabledUsers = @($users | Where-Object -Property Enabled -EQ -Value $true)
    $withoutPreauth = @($enabledUsers |
            Where-Object -Property DoesNotRequirePreAuth -EQ -Value $true)
    Write-Verbose ("Enabled accounts without preauthentication: $($withoutPreauth.Count), " +
        "unread: $($unread.Count)")

    if ($withoutPreauth.Count -eq 0) {
        if ($unread.Count -gt 0) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $unreadNote
            return $null
        }
        if ($enabledUsers.Count -eq 0) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
                'No enabled user account was collected: Maester may lack read access.')
            return $null
        }
        Add-MtTestResultDetail -Result 'No enabled account has Kerberos preauthentication disabled.'
        return $true
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject $withoutPreauth -Column ([ordered]@{
            'Account'           = { $_.SamAccountName }
            'Password last set' = { Format-MtAnssiAdDate $_.PasswordLastSet }
            'Last logon'        = { Format-MtAnssiAdDate $_.LastLogonDate }
        })

    $result = "Found $($withoutPreauth.Count) enabled account(s) with Kerberos preauthentication " +
        "disabled. An attacker can request a ticket encrypted with the key of these accounts " +
        'without knowing their password, then try to crack the password offline.'
    if ($unread.Count -gt 0) { $result += " $unreadNote" }
    $result += "`n`n$table"

    Add-MtTestResultDetail -Result $result
    return $false
}
