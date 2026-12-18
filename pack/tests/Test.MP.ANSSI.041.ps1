function Test-MtAnssiAdUserNeverExpiringPassword {
    <#
    .SYNOPSIS
    ANSSI-AD-041: No more than 10% of accounts should have a never-expiring password.

    .DESCRIPTION
    Counts the user accounts whose password never expires (DONT_EXPIRE_PASSWORD, 0x10000) and
    fails when they are more than 10% of the user accounts. Disabled accounts are counted, in the
    count and in the total: the flag stays on them and applies again as soon as they are enabled.
    The result table shows the enabled state of each account. Computer accounts are not counted.

    Accounts whose flag was not returned cannot be assessed: the test is skipped unless the limit
    is exceeded even if they comply, or when no user account was collected. The enabled state is
    not needed for the verdict.

    Corresponds to the ANSSI Active Directory checkpoint vuln_dont_expire.

    .EXAMPLE
    Test-MtAnssiAdUserNeverExpiringPassword

    Returns $true when at most 10% of the user accounts have a never-expiring password,
    $false when more do, and $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.041.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.041',
        Title = 'No more than 10% of accounts should have a never-expiring password',
        Product = 'ad',
        Feature = 'users',
        Area = 'identity-lifecycle',
        ResourceType = 'User',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'None',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdUserNeverExpiringPassword'

    $maxPercentage = 10

    $adState = Get-MtADDomainState -Categories @('Users', 'Configuration')

    $missing = Get-MtAnssiAdMissingDataReason -State $adState -Name 'Users'
    if ($missing) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $missing
        return $null
    }

    $users = @($adState.Users)
    $unread = @(Get-MtAnssiAdIncompleteObject -InputObject $users -Property 'PasswordNeverExpires')
    $assessed = @($users | Where-Object -Property PasswordNeverExpires -NE -Value $null)
    $neverExpiring = @($assessed | Where-Object -Property PasswordNeverExpires -EQ -Value $true)
    $disabled = @($neverExpiring | Where-Object -Property Enabled -EQ -Value $false)
    Write-Verbose "Assessed: $($assessed.Count), never expiring: $($neverExpiring.Count)"

    if ($users.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            'No user account was collected: Maester may lack read access.')
        return $null
    }

    $unreadNote = "$($unread.Count) of $($users.Count) user accounts could not be assessed: the " +
        'domain controller did not return their userAccountControl.'
    $percentage = [Math]::Round(100 * $neverExpiring.Count / [Math]::Max(1, $assessed.Count), 1)
    $summary = "$($neverExpiring.Count) of $($assessed.Count) user accounts ($percentage%) " +
        "have a password that never expires, $($disabled.Count) of them disabled."

    if ($neverExpiring.Count * 100 -le $users.Count * $maxPercentage) {
        if ($unread.Count -gt 0) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $unreadNote
            return $null
        }
        return Write-MtAnssiAdListPass -State $adState -Result (
            "$summary The limit is $maxPercentage%.")
    }

    $oldestFirst = @($neverExpiring | Sort-Object -Property PasswordLastSet)
    $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject $oldestFirst -Column ([ordered]@{
            'Account'           = { $_.SamAccountName }
            'Enabled'           = { $_.Enabled }
            'Password last set' = { Format-MtAnssiAdDate $_.PasswordLastSet }
            'Last logon'        = { Format-MtAnssiAdDate $_.LastLogonDate }
        })

    $result = "$summary This is more than the $maxPercentage% limit. An attacker who " +
        'compromises one of these accounts can keep long-term access to the domain.'
    if ($unread.Count -gt 0) { $result += " $unreadNote Even so, the limit is exceeded." }
    $result += " $(Get-MtAnssiAdListObjectNote -State $adState)`n`n$table"

    Add-MtTestResultDetail -Result $result
    return $false
}
