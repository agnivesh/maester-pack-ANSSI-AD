function Test-MtAnssiAdRodcRevealList {
    <#
    .SYNOPSIS
    ANSSI-AD-066: The reveal list of an RODC should not hold privileged accounts or groups.

    .DESCRIPTION
    Fails when the msDS-RevealOnDemandGroup list of a read-only domain controller (RODC) holds an
    account or group whose RID is lower than 1000, the range of the built-in and usually
    privileged accounts and groups. Their passwords could then be cached on the RODC. The
    Allowed RODC Password Replication Group, the default entry of the list, is accepted:
    ANSSI-AD-067 checks its members. A domain without an RODC passes.

    The RODCs, users, computers and groups come from Maester. Maester does not collect
    msDS-RevealOnDemandGroup, so the pack reads it from the RODC accounts itself, on the domain
    controller and with the TLS mode of Maester's connection, as the identity running Maester;
    the result names that identity.

    The test is skipped when the domain, its SID, the users, computers, groups or domain
    controller entries were not read, when the read fails, or when it finds nothing but an RODC
    was not returned by the read, returned an empty list, or has an entry that could not be
    resolved.

    Corresponds to the ANSSI Active Directory checkpoint vuln_rodc_reveal.

    .EXAMPLE
    Test-MtAnssiAdRodcRevealList

    Returns $true when no RODC may cache a privileged account, $false when one may, and $null
    when the test is skipped.

    .LINK
    https://maester.dev/docs/commands/Test-MtAnssiAdRodcRevealList
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.066',
        Title = 'The reveal list of an RODC should not hold privileged accounts or groups',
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

    Write-Verbose 'Starting Test-MtAnssiAdRodcRevealList'

    $categories = @('Users', 'Computers', 'Groups', 'DomainControllers')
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
                -Attribute 'msDS-RevealOnDemandGroup')
    } catch {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            Format-MtAnssiAdReadFailure -Subject 'The reveal lists of the RODCs' `
                -ErrorRecord $_ -SafeIdentity $context.SafeIdentity)
        return $null
    }

    $lookup = Get-MtAnssiAdSidByDn -User $adState.Users -Computer $adState.Computers `
        -Group $adState.Groups
    $risks = @(Get-MtAnssiAdRodcRevealRisk -Controller $rodcs -Row $rows -Lookup $lookup `
            -DomainSid ([string]$adState.Domain.DomainSID.Value))
    $note = Format-MtAnssiAdReadNote -Context $context `
        -Subject 'The reveal lists of the read-only domain controllers'
    return Write-MtAnssiAdRevealVerdict -Controller $risks -ReadNote $note
}
