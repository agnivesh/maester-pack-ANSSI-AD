function Test-MtAnssiAdDcInactive {
    <#
    .SYNOPSIS
    ANSSI-AD-020: Domain controllers should authenticate at least every 45 days.

    .DESCRIPTION
    Fails when an enabled domain controller or read-only domain controller has not authenticated
    for more than 45 days, according to the lastLogonTimestamp of its computer account. The
    attribute is replicated with a delay of up to 14 days by default, which the 45 day limit
    absorbs. A controller without a value, or whose enabled state is unknown, cannot be assessed:
    the test fails when another controller is inactive and is skipped otherwise.

    The test is also skipped when a collection was not returned or no enabled domain controller
    account is found.

    Corresponds to the ANSSI Active Directory checkpoint vuln_password_change_inactive_dc.

    .EXAMPLE
    Test-MtAnssiAdDcInactive

    Returns $true when every enabled domain controller authenticated within 45 days, $false when
    one did not, and $null when the test is skipped.

    .LINK
    https://maester.dev/docs/commands/Test-MtAnssiAdDcInactive
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.020',
        Title = 'Domain controllers should authenticate at least every 45 days',
        Product = 'ad',
        Feature = 'domain-controllers',
        Area = 'identity-lifecycle',
        ResourceType = 'DomainController',
        Severity = 'Low',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'None',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdDcInactive'

    $maxAgeDays = 45
    $now = (Get-Date).ToUniversalTime()

    $adState = Get-MtADDomainState -Categories @('Computers', 'DomainControllers')

    $missing = Get-MtAnssiAdMissingDataReason -State $adState -Name 'Computers', 'DomainControllers'
    if ($missing) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $missing
        return $null
    }

    $controllers = @(Get-MtAnssiAdDomainController -Computer $adState.Computers `
            -DomainController $adState.DomainControllers)
    $found = Get-MtAnssiAdStaleComputer -Computer @($controllers | ForEach-Object Computer) `
        -Attribute LastLogonDate -Cutoff $now.AddDays(-$maxAgeDays)
    $inactive = @($found.Stale)
    $unknownNote = "$($found.UnknownCount) domain controller account(s) could not be assessed: " +
        'the directory returned no enabled state or no lastLogonTimestamp for them.'

    if ($inactive.Count -eq 0 -and $found.UnknownCount -gt 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $unknownNote
        return $null
    }

    if ($found.EnabledCount -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            'No enabled domain controller computer account was found in the collected data.')
        return $null
    }

    if ($inactive.Count -eq 0) {
        Add-MtTestResultDetail -Result ("All $($found.EnabledCount) enabled domain controllers " +
            "authenticated within the last $maxAgeDays days.")
        return $true
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable `
        -InputObject @($inactive | Sort-Object -Property Date, { $_.Computer.Name }) `
        -DomainSource { $_.Computer.DistinguishedName } `
        -Column ([ordered]@{
            'Domain controller' = { $_.Computer.Name }
            'Type'              = { @($controllers | Where-Object Computer -EQ $_.Computer).Type }
            'Last logon'        = { Format-MtAnssiAdDate $_.Date }
            'Age in days'       = { [Math]::Floor(($now - $_.Date).TotalDays) }
        })

    $result = "$($inactive.Count) of $($found.EnabledCount) enabled domain controllers have not " +
        "authenticated for more than $maxAgeDays days. A domain controller must authenticate and " +
        'change its password every 30 days: one that does not is out of sync.'
    if ($found.UnknownCount -gt 0) { $result += " $unknownNote" }

    Add-MtTestResultDetail -Result "$result`n`n$table"
    return $false
}
