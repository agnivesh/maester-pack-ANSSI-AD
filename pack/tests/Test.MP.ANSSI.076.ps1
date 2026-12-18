function Test-MtAnssiAdBuiltInAdministratorRecentLogon {
    <#
    .SYNOPSIS
    ANSSI-AD-076: The built-in administrator account should not have logged on in the last 30 days.

    .DESCRIPTION
    Fails when the lastLogonTimestamp of the built-in domain administrator (the account whose SID
    is the domain SID followed by 500, whatever its name or state) is less than 30 days old. The
    attribute is replicated with a delay of up to 14 days, and a Kerberos service ticket issued
    through S4U2self also updates it. Without a value the account passes when another user shows
    the attribute; otherwise the test is skipped, as a value not set cannot be told from one not
    read. ANSSI lists this point as a warning, not as a vulnerability.

    Corresponds to the ANSSI Active Directory warning warning_rid500.

    .EXAMPLE
    Test-MtAnssiAdBuiltInAdministratorRecentLogon

    Returns $true when the account has not logged on for 30 days, $false when it has, and $null
    when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.076.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.076',
        Title = 'The built-in administrator account should not be used day to day',
        Product = 'ad',
        Feature = 'account-security',
        Area = 'privileged-access',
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

    Write-Verbose 'Starting Test-MtAnssiAdBuiltInAdministratorRecentLogon'
    $maxAgeDays = 30
    $cutoff = (Get-Date).ToUniversalTime().AddDays(-$maxAgeDays)

    $adState = Get-MtADDomainState -Categories 'Domain', 'Users'
    $missing = Get-MtAnssiAdMissingDataReason -State $adState -Name 'Domain', 'Users'
    if ($missing) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $missing
        return $null
    }

    $users = @($adState.Users)
    $accounts = @(Get-MtAnssiAdBuiltInAdministrator -Domain $adState.Domain -User $users)
    if ($accounts.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            'The built-in administrator (relative identifier 500) was not found: the SID of the ' +
            'domain is not known, or no such account is among the collected users, although ' +
            'every domain has one. The identity that collected the data may not read it.')
        return $null
    }

    $split = Select-MtAnssiAdRecentLogon -Account $accounts -User $users -Cutoff $cutoff
    $recent = @($split.Recent); $unset = @($split.Unset)
    $limit = 'The lastLogonTimestamp attribute is replicated with a delay of up to 14 days, so ' +
        'a use in the last two weeks may not show yet. A Kerberos service ticket issued ' +
        'through S4U2self for this account also updates it: when the account was not used by ' +
        'a person, find the application that asked for the ticket.'

    if ($recent.Count -eq 0 -and $unset.Count -gt 0 -and -not $split.Readable) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            'The built-in administrator has no lastLogonTimestamp, and no other user shows one: ' +
            'an attribute that is not set cannot be told from one that was not read.')
        return $null
    }

    if ($recent.Count -eq 0) {
        $note = if ($unset.Count -gt 0) {
            ' The account has no lastLogonTimestamp: it never logged on, or the logon is not ' +
            'replicated yet.'
        }
        Add-MtTestResultDetail -Result (
            "The built-in administrator account has not logged on in the last $maxAgeDays " +
            "days.$note $limit")
        return $true
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject $recent -Column ([ordered]@{
            'Account'    = { $_.SamAccountName }
            'Enabled'    = { $_.Enabled }
            'Last logon' = { Format-MtAnssiAdDate $_.LastLogonDate }
            'SID'        = { ConvertFrom-MtAnssiAdSidValue -Value $_.Sid }
        })
    Add-MtTestResultDetail -Result (
        "$($recent.Count) built-in administrator account(s) logged on in the last $maxAgeDays " +
        "days. This account is exempt from some security policies and is meant to be used " +
        "only to repair the domain. $limit`n`n$table")
    return $false
}
