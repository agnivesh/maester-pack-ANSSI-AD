function Test-MtAnssiAdDcStalePassword {
    <#
    .SYNOPSIS
    ANSSI-AD-019: Domain controller passwords should be changed at least every 45 days.

    .DESCRIPTION
    Fails when the computer account of a domain controller or read-only domain controller, enabled
    or disabled, has not changed its password for more than 45 days, or never did. Domain
    controllers change their password automatically every 30 days by default. The result shows
    whether each account is enabled.

    The test is skipped when a collection was not returned and when no domain controller account
    is found.

    Corresponds to the ANSSI Active Directory checkpoint vuln_password_change_dc_no_change.

    .EXAMPLE
    Test-MtAnssiAdDcStalePassword

    Returns $true when every domain controller changed its password within 45 days, $false when
    one did not, and $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.019.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.019',
        Title = 'Domain controller passwords should be changed at least every 45 days',
        Product = 'ad',
        Feature = 'domain-controllers',
        Area = 'infrastructure',
        ResourceType = 'DomainController',
        Severity = 'Critical',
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
    # A password that was never set is stale, so every account is assessed.
    $found = Get-MtAnssiAdStaleComputer -Computer @($controllers | ForEach-Object Computer) `
        -Attribute PasswordLastSet -Cutoff $now.AddDays(-$maxAgeDays) -NullIsStale -IncludeDisabled
    $stale = @($found.Stale)

    if ($stale.Count -eq 0) {
        $pass = "All $($controllers.Count) domain controller computer accounts changed their " +
            "password within the last $maxAgeDays days."
        return Write-MtAnssiAdListPass -State $adState -Result (
            (@($pass, $entraNote) -ne '') -join ' ')
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable `
        -InputObject @($stale | Sort-Object -Property Date, { $_.Computer.Name }) `
        -DomainSource { $_.Computer.DistinguishedName } `
        -Column ([ordered]@{
            'Domain controller' = { $_.Computer.Name }
            'Type'              = { @($controllers | Where-Object Computer -EQ $_.Computer).Type }
            'Enabled'           = { $_.Computer.Enabled ?? 'Unknown' }
            'Password last set' = { Format-MtAnssiAdDate $_.Date }
            'Last logon'        = { Format-MtAnssiAdDate $_.Computer.LastLogonDate -NullText 'Unknown' }
            'Age in days'       = {
                if ($null -eq $_.Date) { 'n/a' } else { [Math]::Floor(($now - $_.Date).TotalDays) }
            }
        })
    $lead = "$($stale.Count) of $($controllers.Count) domain controller computer accounts " +
        "have not changed their password for more than $maxAgeDays days, so their secrets are " +
        'not renewed. The cause must be investigated: it may be a sign of compromise.'
    $listNote = Get-MtAnssiAdListObjectNote -State $adState
    $result = (@($lead, $entraNote, $listNote) -ne '') -join ' '
    Add-MtTestResultDetail -Result "$result`n`n$table"
    return $false
}
