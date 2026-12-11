function Test-MtAnssiAdManagedServiceAccountStalePassword {
    <#
    .SYNOPSIS
    ANSSI-AD-048: Managed service accounts should have changed their password within 90 days.

    .DESCRIPTION
    Fails when an enabled group managed service account (gMSA) or standalone managed service
    account (MSA) has a password older than 90 days, or no password date. Windows rotates these
    passwords every 30 days by default, so an old password means the rotation has stopped.
    Disabled accounts and delegated managed service accounts (dMSA) are not evaluated. gMSAs are
    found by their object class or in the ServiceAccounts category; an MSA only by its object
    class. A computer that cannot be classified, or an account without an enabled state, cannot
    be assessed: the test is skipped unless another account is reported.

    Corresponds to the ANSSI Active Directory checkpoint vuln_password_change_msa_no_change_90.

    .EXAMPLE
    Test-MtAnssiAdManagedServiceAccountStalePassword

    Returns $true when no managed service account is stale, else $false; $null if skipped.

    .LINK
    https://maester.dev/docs/commands/Test-MtAnssiAdManagedServiceAccountStalePassword
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.048',
        Title = 'Managed service accounts should have changed their password within 90 days',
        Product = 'ad',
        Feature = 'account-security',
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

    Write-Verbose 'Starting Test-MtAnssiAdManagedServiceAccountStalePassword'

    $maxAgeDays = 90
    $now = (Get-Date).ToUniversalTime()

    $adState = Get-MtADDomainState -Categories @('Computers', 'ServiceAccounts')

    $reason = Get-MtAnssiAdMissingDataReason -State $adState -Name 'ServiceAccounts'
    if (-not $reason) { $reason = Get-MtAnssiAdEmptyDataReason -State $adState -Name 'Computers' }
    if ($reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $reason
        return $null
    }

    $computers = @($adState.Computers)
    $accounts = @(Get-MtAnssiAdManagedServiceAccount -Computer $computers `
            -ServiceAccount @($adState.ServiceAccounts))
    $classified = @($accounts.DistinguishedName | Where-Object { $_ })
    $unclassified = @(Get-MtAnssiAdIncompleteObject -InputObject $computers `
            -Property 'ObjectClass' |
            Where-Object { -not $_.DistinguishedName -or $_.DistinguishedName -notin $classified })
    $found = Get-MtAnssiAdStaleComputer -Computer $accounts `
        -Attribute PasswordLastSet -Cutoff $now.AddDays(-$maxAgeDays) -NullIsStale
    $unread = $unclassified +
        @(Get-MtAnssiAdIncompleteObject -InputObject $accounts -Property 'Enabled')
    $unreadNote = "$($unread.Count) of $($computers.Count) computer accounts could not be " +
        'assessed: without their objectClass the test cannot tell whether they are standalone ' +
        'managed service accounts, or their userAccountControl was not returned.'
    if ($found.Stale.Count -eq 0) {
        if ($unread.Count -gt 0) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $unreadNote
            return $null
        }
        Add-MtTestResultDetail -Result (
            "No enabled managed service account has a password older than $maxAgeDays days " +
            "($($found.EnabledCount) checked).")
        return $true
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable `
        -InputObject @($found.Stale | Sort-Object -Property Date, { $_.Computer.Name }) `
        -DomainSource { $_.Computer.DistinguishedName } `
        -Column ([ordered]@{
            'Account'           = { $_.Computer.Name }
            'Type'              = { $_.Computer.Type }
            'Password last set' = { Format-MtAnssiAdDate $_.Date }
            'Last logon'        = { Format-MtAnssiAdDate $_.Computer.LastLogonDate }
        })

    $result = "$($found.Stale.Count) of $($found.EnabledCount) enabled managed service accounts " +
        "have not changed their password for more than $maxAgeDays days. Their automatic " +
        'rotation has stopped; find out why.'
    if ($unread.Count -gt 0) { $result += " $unreadNote" }
    $result += "`n`n$table"

    Add-MtTestResultDetail -Result $result
    return $false
}
