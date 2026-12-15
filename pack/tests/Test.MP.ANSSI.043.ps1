function Test-MtAnssiAdUserKerberosDesKeyOnly {
    <#
    .SYNOPSIS
    ANSSI-AD-043: User accounts should not be restricted to Kerberos DES encryption.

    .DESCRIPTION
    Reports the user accounts, enabled or disabled, that are restricted to the DES encryption
    types for Kerberos keys (USE_DES_KEY_ONLY, 0x200000). A disabled account is reported too: the
    flag stays on it and applies again as soon as the account is enabled. The result table shows
    the enabled state of each account.

    The test is skipped when no user account is in the collected data. A user account whose flag
    was not returned cannot be assessed: the test fails when another account is reported, and is
    skipped otherwise. The enabled state is not needed for the verdict.

    Corresponds to the ANSSI Active Directory checkpoint vuln_kerberos_properties_deskey.

    .EXAMPLE
    Test-MtAnssiAdUserKerberosDesKeyOnly

    Returns $true when no user account is restricted to DES, $false when at least one is, and
    $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.043.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.043',
        Title = 'User accounts should not be restricted to Kerberos DES encryption',
        Product = 'ad',
        Feature = 'users',
        Area = 'authentication',
        ResourceType = 'User',
        Severity = 'High',
        UserImpact = 'Medium',
        ImplementationCost = 'Low',
        Mitre = 'T1558',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdUserKerberosDesKeyOnly'

    $adState = Get-MtADDomainState -Categories @('Users', 'Computers', 'ServiceAccounts')

    $collectionGap = Get-MtAnssiAdMissingDataReason -State $adState `
        -Name @('Users', 'Computers', 'ServiceAccounts')
    if (-not $collectionGap) {
        $collectionGap = Get-MtAnssiAdEmptyDataReason -State $adState -Name @('Users', 'Computers')
    }

    $accountResult = Get-MtAnssiAdDesKeyOnlyAccount -User $adState.Users `
        -Computer $adState.Computers -ServiceAccount $adState.ServiceAccounts
    $candidates = @($accountResult.Account)
    $desOnly = @($candidates | Where-Object -Property Assessed -EQ -Value $true)
    $unread = $candidates.Count - $desOnly.Count
    $total = $accountResult.Total
    $unreadNote = "$unread of $total accounts could not be assessed: the domain controller " +
        'did not return their userAccountControl.'
    $disabled = @($desOnly | Where-Object -Property Enabled -EQ -Value $false)
    Write-Verbose "Accounts restricted to DES: $($desOnly.Count), unread: $unread"

    if ($desOnly.Count -eq 0) {
        if ($collectionGap -or $unread -gt 0) {
            $skipReason = if ($collectionGap) { $collectionGap } else { $unreadNote }
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $skipReason
            return $null
        }
        $summary = 'No user, computer, or service account is restricted to Kerberos DES encryption.'
        Add-MtTestResultDetail -Result $summary
        return $true
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject $desOnly -Column ([ordered]@{
            'Type'              = { $_.Type }
            'Account'           = { $_.Name }
            'Enabled'           = { $_.Enabled }
            'Password last set' = { Format-MtAnssiAdDate $_.PasswordLastSet }
            'Last logon'        = { Format-MtAnssiAdDate $_.LastLogonDate }
        })

    $result = "Found $($desOnly.Count) account(s) restricted to Kerberos DES encryption, " +
        "$($disabled.Count) of them disabled. DES is a weak algorithm: tickets issued for these " +
        'accounts are much easier to crack. A disabled account keeps the flag when it is enabled ' +
        'again.'
    if ($unread -gt 0) { $result += " $unreadNote" }
    if ($collectionGap) { $result += " $collectionGap" }
    $result += "`n`n$table"

    Add-MtTestResultDetail -Result $result
    return $false
}
