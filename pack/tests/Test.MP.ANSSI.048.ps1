function Test-MtAnssiAdManagedServiceAccountStalePassword {
    <#
    .SYNOPSIS
    ANSSI-AD-048: Managed service accounts should have changed their password within 90 days.

    .DESCRIPTION
    Fails when an enabled group (gMSA), standalone (MSA) or delegated (dMSA) managed service
    account has a password older than 90 days, or no password date. Windows rotates these
    passwords every 30 days by default, so an old password means the rotation has stopped.
    Disabled accounts are ignored. Because Maester gives no objectClass for computers, the test
    runs its own LDAP search and judges the union with Maester's data. An unreadable enabled state
    or password date, a failed search, or List Object mode prevents a pass.

    Corresponds to the ANSSI Active Directory checkpoint vuln_password_change_msa_no_change_90.

    .EXAMPLE
    Test-MtAnssiAdManagedServiceAccountStalePassword

    Returns $true when no managed service account is stale, else $false; $null if skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.048.md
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

    $adState = Get-MtADDomainState -Categories @('Computers', 'ServiceAccounts', 'Configuration')

    $reason = Get-MtAnssiAdMissingDataReason -State $adState -Name 'ServiceAccounts'
    if (-not $reason) { $reason = Get-MtAnssiAdEmptyDataReason -State $adState -Name 'Computers' }
    if ($reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $reason
        return $null
    }

    $read = Read-MtAnssiAdManagedServiceAccount -State $adState
    $searched = if ($read.Reason) { $null } else { $read.Account }
    $accounts = @(Get-MtAnssiAdManagedServiceAccount -Computer @($adState.Computers) `
            -ServiceAccount @($adState.ServiceAccounts) -Searched $searched)
    $gap = Get-MtAnssiAdManagedAccountGap -Account $accounts -Read $read `
        -ListObject (Get-MtAnssiAdListObjectGap -State $adState)
    $found = Get-MtAnssiAdStaleComputer -Computer @($accounts | Where-Object { $_.PasswordRead }) `
        -Attribute PasswordLastSet -Cutoff $now.AddDays(-$maxAgeDays) -NullIsStale
    if ($found.Stale.Count -eq 0) {
        $lead = "No enabled managed service account has a password older than $maxAgeDays " +
        "days ($($found.EnabledCount) checked)."
        if ($accounts.Count -eq 0) {
            $lead = "No managed service account was found, in Maester's data or by the pack's " +
            'own search.'
        }
        return Write-MtAnssiAdNoFindingVerdict -Gap $gap.Gap `
            -Text "$($gap.Gap) $lead $($gap.Note)".Trim()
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
    Add-MtTestResultDetail -Result "$result $($gap.Gap) $($gap.Note)`n`n$table"
    return $false
}
