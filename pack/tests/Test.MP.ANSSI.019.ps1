function Test-MtAnssiAdDcStalePassword {
    <#
    .SYNOPSIS
    ANSSI-AD-019: Domain controller passwords should be changed at least every 45 days.

    .DESCRIPTION
    Fails when the computer account of an enabled domain controller or read-only domain controller
    has not changed its password for more than 45 days, or never did. Domain controllers change
    their password automatically every 30 days by default.

    The test is skipped when a collection was not returned, when no enabled domain controller
    account is found, and when no password is stale but an account's enabled state is unknown.

    Corresponds to the ANSSI Active Directory checkpoint vuln_password_change_dc_no_change.

    .EXAMPLE
    Test-MtAnssiAdDcStalePassword

    Returns $true when every enabled domain controller changed its password within 45 days, $false
    when one did not, and $null when the test is skipped.

    .LINK
    https://maester.dev/docs/commands/Test-MtAnssiAdDcStalePassword
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.019',
        Title = 'Domain controller passwords should be changed at least every 45 days',
        Product = 'ad',
        Feature = 'domain-controllers',
        Area = 'infrastructure',
        ResourceType = 'DomainController',
        Severity = 'Low',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'None',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdDcStalePassword'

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
        -Attribute PasswordLastSet -Cutoff $now.AddDays(-$maxAgeDays) -NullIsStale
    $stale = @($found.Stale)
    $unknownNote = "$($found.UnknownCount) domain controller account(s) could not be assessed: " +
        'the directory did not return whether they are enabled.'

    if ($stale.Count -eq 0 -and $found.UnknownCount -gt 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $unknownNote
        return $null
    }

    if ($found.EnabledCount -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            'No enabled domain controller computer account was found in the collected data.')
        return $null
    }

    if ($stale.Count -eq 0) {
        Add-MtTestResultDetail -Result ("All $($found.EnabledCount) enabled domain controllers " +
            "changed their password within the last $maxAgeDays days.")
        return $true
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable `
        -InputObject @($stale | Sort-Object -Property Date, { $_.Computer.Name }) `
        -DomainSource { $_.Computer.DistinguishedName } `
        -Column ([ordered]@{
            'Domain controller' = { $_.Computer.Name }
            'Type'              = { @($controllers | Where-Object Computer -EQ $_.Computer).Type }
            'Password last set' = { Format-MtAnssiAdDate $_.Date }
            'Age in days'       = {
                if ($null -eq $_.Date) { 'n/a' } else { [Math]::Floor(($now - $_.Date).TotalDays) }
            }
        })

    $result = "$($stale.Count) of $($found.EnabledCount) enabled domain controller computer " +
        "accounts have not changed their password for more than $maxAgeDays days, so their " +
        'secrets are not renewed. The cause must be investigated: it may be a sign of compromise.'
    if ($found.UnknownCount -gt 0) { $result += " $unknownNote" }

    Add-MtTestResultDetail -Result "$result`n`n$table"
    return $false
}
