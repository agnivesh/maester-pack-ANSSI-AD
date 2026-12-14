function Test-MtAnssiAdSysvolNtfrsReplication {
    <#
    .SYNOPSIS
    ANSSI-AD-054: SYSVOL should be replicated with DFS Replication instead of NTFRS.

    .DESCRIPTION
    Fails when a domain controller or read-only domain controller has no SYSVOL subscription of
    the DFS Replication service, or when the migration from the File Replication Service (NTFRS)
    to DFS Replication is not finished: the global state of the domain (msDFSR-Flags of
    CN=DFSR-GlobalSettings,CN=System) or the local state of a controller is Prepared or
    Redirected, or the domain records no state while NTFRS member objects remain. NTFRS still
    replicates SYSVOL until the state is Eliminated.

    A domain without a recorded state and without NTFRS member objects passes, as a domain created
    with DFS Replication does; the result says so. The test is skipped when the data it needs
    could not be read (the collected data, or the migration state read by the pack), when no domain
    controller is found, when a migration value is no state, or when none lacks a subscription but
    some could not be matched with one.

    Corresponds to the ANSSI Active Directory checkpoint vuln_sysvol_ntfrs.

    .EXAMPLE
    Test-MtAnssiAdSysvolNtfrsReplication

    Returns $true when every controller has a subscription, else $false; $null when skipped.

    .LINK
    https://maester.dev/docs/commands/Test-MtAnssiAdSysvolNtfrsReplication
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.054',
        Title = 'SYSVOL should be replicated with DFS Replication instead of NTFRS',
        Product = 'ad',
        Feature = 'replication',
        Area = 'infrastructure',
        ResourceType = 'Tenant',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'High',
        Mitre = 'None',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdSysvolNtfrsReplication'

    $categories = 'Computers', 'DomainControllers', 'DfsrSubscriptions', 'Domain'
    $adState = Get-MtADDomainState -Categories $categories

    $missing = Get-MtAnssiAdMissingDataReason -State $adState -Name $categories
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

    $unknown = @(Get-MtAnssiAdIncompleteObject -InputObject @($controllers.Computer) `
            -Property 'DistinguishedName')
    $unassessed = "$($unknown.Count) of $($controllers.Count) domain controllers could not be " +
        'assessed: their distinguished name was not returned.'
    $missing = @(Get-MtAnssiAdControllerWithoutSysvolDfsr -Controller $controllers `
            -Subscription $adState.DfsrSubscriptions)

    if ($missing.Count -eq 0 -and $unknown.Count -gt 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $unassessed
        return $null
    }

    $read = Read-MtAnssiAdSysvolMigration -State $adState -Controller $controllers
    return Write-MtAnssiAdSysvolVerdict -Controller $controllers -Missing $missing `
        -Unknown $unknown -Read $read
}
