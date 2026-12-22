function Test-MtAnssiAdRodcNeverRevealList {
    <#
    .SYNOPSIS
    ANSSI-AD-065: Each RODC never-reveal list should include the default privileged groups.

    .DESCRIPTION
    Fails when the msDS-NeverRevealGroup list of a read-only domain controller (RODC) lacks one of
    Administrators, Server Operators, Account Operators, Backup Operators or the Denied RODC
    Password Replication Group. Accounts of those groups could then have their secrets cached on
    the RODC, where they are exposed if the RODC is compromised. Only direct entries of the list
    count. A domain in which neither Maester nor the pack's own search finds an RODC passes.

    The groups come from Maester, and the RODCs from Maester and the pack's own search together.
    Maester does not collect msDS-NeverRevealGroup, so that search reads it, on the domain
    controller and with the TLS mode of Maester's connection, as the identity running Maester;
    the result names that identity and the RODCs that one of the two did not find.

    The test is skipped when the domain, its SID, the computers, the groups or the domain
    controller entries were not read, when no domain controller account is found, when the
    search fails, or when it finds no gap but an RODC was not returned by the search, a required
    group was not found, or List Object mode is on, in which an RODC can be hidden.

    Corresponds to the ANSSI Active Directory checkpoint vuln_rodc_never_reveal.

    .EXAMPLE
    Test-MtAnssiAdRodcNeverRevealList

    Returns $true when every RODC lists all the groups, $false when one does not, and $null when
    the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.065.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.065',
        Title = 'Each RODC never-reveal list should include the default privileged groups',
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
    $adState = Get-MtADDomainState -Categories (
        @('Domain') + $categories + 'Configuration')
    $reason = Get-MtAnssiAdRodcStateReason -State $adState -Name $categories
    if ($reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $reason
        return $null
    }

    $read = Read-MtAnssiAdRodcList -State $adState -Attribute 'msDS-NeverRevealGroup'
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }
    $listObject = Get-MtAnssiAdListObjectGap -State $adState
    $note = (@($read.SourceNote, $read.ReadNote, $listObject.Note) -ne '') -join ' '
    $rodcs = @($read.Rodc) + @($read.Unseen)
    if ($rodcs.Count -eq 0 -and -not $listObject.Gap) {
        Add-MtTestResultDetail -Result (
            "Maester and the pack's own search found no read-only domain controller. One that " +
            "neither Maester nor the pack can read would go unnoticed. $note")
        return $true
    }

    $gaps = @(Get-MtAnssiAdRodcNeverRevealGap -Controller $rodcs -Row $read.Row `
            -Group $adState.Groups -DomainSid ([string]$adState.Domain.DomainSID.Value))
    return Write-MtAnssiAdNeverRevealVerdict -Controller $gaps -ReadNote $note -Gap $listObject.Gap
}
