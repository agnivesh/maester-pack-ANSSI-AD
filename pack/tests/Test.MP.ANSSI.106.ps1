function Test-MtAnssiAdPasswordNotRequired {
    <#
    .SYNOPSIS
    Additional check 106: Enabled accounts should not be allowed to have no password.

    .DESCRIPTION
    Reports the enabled user and computer accounts that have the PASSWD_NOTREQD flag (0x20) in
    userAccountControl. The flag permits an empty password, whatever the password policy says.
    It does not show that the password is empty: the result must not be read as that. Disabled
    accounts (such as Guest) and interdomain trust accounts, which have the flag by default, are
    not reported. The result table shows the type of each account.

    This check is not part of the ANSSI checklist.

    The test is skipped when the users or the computers were not returned, or none was. An
    account whose userAccountControl was not returned cannot be assessed: the test fails when
    another account is reported, and is skipped otherwise.

    .EXAMPLE
    Test-MtAnssiAdPasswordNotRequired

    Returns $true when no enabled account has the flag, $false when at least one has it, and
    $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.106.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.106',
        Title = 'Enabled accounts should not be allowed to have no password',
        Product = 'ad',
        Feature = 'account-security',
        Area = 'authentication',
        ResourceType = 'User',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'T1078.002',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdPasswordNotRequired'

    $categories = @('Users', 'Computers')
    $adState = Get-MtADDomainState -Categories $categories

    $reason = Get-MtAnssiAdEmptyDataReason -State $adState -Name $categories
    if ($reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $reason
        return $null
    }

    $candidates = @(Get-MtAnssiAdPasswordNotRequiredAccount -User $adState.Users `
            -Computer $adState.Computers)
    $found = @($candidates | Where-Object -Property Assessed -EQ -Value $true)
    $unread = $candidates.Count - $found.Count
    $total = @($adState.Users).Count + @($adState.Computers).Count
    $unreadNote = "$unread of $total user and computer accounts could not be assessed: the " +
        'domain controller did not return their userAccountControl.'
    Write-Verbose "Accounts with PASSWD_NOTREQD: $($found.Count), unread: $unread"

    if ($found.Count -eq 0) {
        if ($unread -gt 0) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $unreadNote
            return $null
        }
        Add-MtTestResultDetail -Result ('No enabled user or computer account has the ' +
            'PASSWD_NOTREQD flag. Disabled accounts and trust accounts are not judged.')
        return $true
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject $found -Column ([ordered]@{
            'Type'              = { $_.Type }
            'Account'           = { $_.Name }
            'Password last set' = { Format-MtAnssiAdDate $_.PasswordLastSet }
            'Last logon'        = { Format-MtAnssiAdDate $_.LastLogonDate }
        })

    $result = "Found $($found.Count) enabled account(s) with the PASSWD_NOTREQD flag. The flag " +
        'permits an empty password, whatever the password policy says. It does not show that ' +
        'the password is empty.'
    if ($unread -gt 0) { $result += " $unreadNote" }
    $result += "`n`n$table"

    Add-MtTestResultDetail -Result $result
    return $false
}
