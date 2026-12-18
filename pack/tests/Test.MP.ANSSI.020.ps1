function Test-MtAnssiAdDcInactive {
    <#
    .SYNOPSIS
    ANSSI-AD-020: Domain controllers should authenticate at least every 45 days.

    .DESCRIPTION
    Fails when a domain controller or read-only domain controller, enabled or disabled, has not
    authenticated for more than 45 days, according to the lastLogonTimestamp of its computer
    account, replicated with a delay of up to 14 days by default. The result shows whether each
    account is enabled.

    The test is skipped when a collection was not returned, when no domain controller account is
    found, and when no account is inactive but some have no lastLogonTimestamp.

    Corresponds to the ANSSI Active Directory checkpoint vuln_password_change_inactive_dc.

    .EXAMPLE
    Test-MtAnssiAdDcInactive

    Returns $true when every domain controller authenticated within 45 days, $false when one did
    not, and $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.020.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.020',
        Title = 'Domain controllers should authenticate at least every 45 days',
        Product = 'ad',
        Feature = 'domain-controllers',
        Area = 'identity-lifecycle',
        ResourceType = 'DomainController',
        Severity = 'Critical',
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
    $adState = Get-MtADDomainState -Categories (
        'Domain', 'Computers', 'DomainControllers', 'Configuration')
    $missing = Get-MtAnssiAdMissingDataReason -State $adState -Name 'Computers', 'DomainControllers'
    if ($missing) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $missing
        return $null
    }

    $controllers = @(Get-MtAnssiAdDomainController -Computer $adState.Computers `
            -DomainController $adState.DomainControllers)
    if ($controllers.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            'No domain controller computer account was found in the collected data.')
        return $null
    }

    $resolved = Resolve-MtAnssiAdEntraKerberosController -Controller $controllers -State $adState
    $controllers = @($resolved.Controller)
    $entraNote = Format-MtAnssiAdEntraKerberosNote -Resolution $resolved
    $found = Get-MtAnssiAdStaleComputer -Computer @($controllers | ForEach-Object Computer) `
        -Attribute LastLogonDate -Cutoff $now.AddDays(-$maxAgeDays) -IncludeDisabled
    $inactive = @($found.Stale)
    $unknownNote = "$($found.UnknownCount) domain controller account(s) could not be assessed: " +
        'the directory returned no lastLogonTimestamp for them.'

    if ($inactive.Count -eq 0 -and $found.UnknownCount -gt 0) {
        $skip = (@($unknownNote, $entraNote) -ne '') -join ' '
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $skip
        return $null
    }
    if ($inactive.Count -eq 0) {
        $pass = "All $($controllers.Count) domain controller computer accounts authenticated " +
            "within the last $maxAgeDays days."
        return Write-MtAnssiAdListPass -State $adState -Result (
            (@($pass, $entraNote) -ne '') -join ' ')
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable `
        -InputObject @($inactive | Sort-Object -Property Date, { $_.Computer.Name }) `
        -DomainSource { $_.Computer.DistinguishedName } `
        -Column ([ordered]@{
            'Domain controller' = { $_.Computer.Name }
            'Type'              = { @($controllers | Where-Object Computer -EQ $_.Computer).Type }
            'Enabled'           = { $_.Computer.Enabled ?? 'Unknown' }
            'Last logon'        = { Format-MtAnssiAdDate $_.Date }
            'Password last set' = { Format-MtAnssiAdDate $_.Computer.PasswordLastSet -NullText 'Never/Unknown' }
            'Age in days'       = { [Math]::Floor(($now - $_.Date).TotalDays) }
        })
    $lead = "$($inactive.Count) of $($controllers.Count) domain controller computer accounts " +
        "have not authenticated for more than $maxAgeDays days. A domain controller must " +
        'authenticate and change its password every 30 days: one that does not is out of sync.'
    $listNote = Get-MtAnssiAdListObjectNote -State $adState
    $result = (@($lead, $entraNote, $listNote) -ne '') -join ' '
    if ($found.UnknownCount -gt 0) { $result += " $unknownNote" }
    Add-MtTestResultDetail -Result "$result`n`n$table"
    return $false
}
