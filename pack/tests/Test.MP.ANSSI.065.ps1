function Test-MtAnssiAdRodcNeverRevealList {
    <#
    .SYNOPSIS
    ANSSI-AD-065: Each RODC never-reveal list should hold the default privileged groups.

    .DESCRIPTION
    Fails when the msDS-NeverRevealGroup list of a read-only domain controller (RODC) lacks one of
    Administrators, Server Operators, Account Operators, Backup Operators or the Denied RODC
    Password Replication Group. Accounts of those groups could then have their secrets cached on
    the RODC, where they are exposed if the RODC is compromised. Only direct entries of the list
    count. A domain without an RODC passes.

    The RODCs and the groups come from Maester. Maester does not collect msDS-NeverRevealGroup,
    so the pack reads it from the RODC accounts itself, on the domain controller and with the TLS
    mode of Maester's connection, as the identity running Maester; the result names that
    identity.

    The test is skipped when the domain, its SID, the computers, the groups or the domain
    controller entries were not read, when the read fails, or when it finds no gap but an RODC
    was not returned by the read or a required group was not found.

    Corresponds to the ANSSI Active Directory checkpoint vuln_rodc_never_reveal.

    .EXAMPLE
    Test-MtAnssiAdRodcNeverRevealList

    Returns $true when every RODC lists all the groups, $false when one does not, and $null when
    the test is skipped.

    .LINK
    https://maester.dev/docs/commands/Test-MtAnssiAdRodcNeverRevealList
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.065',
        Title = 'Each RODC never-reveal list should hold the default privileged groups',
        Product = 'ad',
        Feature = 'domain-controllers',
        Area = 'privileged-access',
        ResourceType = 'DomainController',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'T1003',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdRodcNeverRevealList'

    $categories = @('Computers', 'Groups', 'DomainControllers')
    $adState = Get-MtADDomainState -Categories (@('Domain') + $categories)
    $reason = Get-MtAnssiAdRodcStateReason -State $adState -Name $categories
    if ($reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $reason
        return $null
    }

    $rodcs = @(Get-MtAnssiAdDomainController -Computer $adState.Computers `
            -DomainController $adState.DomainControllers | Where-Object { $_.Type -eq 'ReadOnly' })
    if ($rodcs.Count -eq 0) {
        Add-MtTestResultDetail -Result 'The domain has no read-only domain controller.'
        return $true
    }

    $context = Get-MtAnssiAdReadContext -State $adState
    try {
        $rows = @(Search-MtAnssiAdRodc -Evidence $adState.ProtocolEvidence `
                -Attribute 'msDS-NeverRevealGroup')
    } catch {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            Format-MtAnssiAdReadFailure -Subject 'The never-reveal lists of the RODCs' `
                -ErrorRecord $_ -SafeIdentity $context.SafeIdentity)
        return $null
    }

    $gaps = @(Get-MtAnssiAdRodcNeverRevealGap -Controller $rodcs -Row $rows `
            -Group $adState.Groups -DomainSid ([string]$adState.Domain.DomainSID.Value))
    $note = Format-MtAnssiAdReadNote -Context $context `
        -Subject 'The never-reveal lists of the read-only domain controllers'
    return Write-MtAnssiAdNeverRevealVerdict -Controller $gaps -ReadNote $note
}
