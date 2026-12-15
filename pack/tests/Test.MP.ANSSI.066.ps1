function Test-MtAnssiAdRodcRevealList {
    <#
    .SYNOPSIS
    ANSSI-AD-066: The reveal list of an RODC should not hold privileged accounts or groups.

    .DESCRIPTION
    Fails when the msDS-RevealOnDemandGroup list of a read-only domain controller (RODC) holds an
    account or group whose RID is lower than 1000, the range of the built-in and usually
    privileged accounts and groups. Their passwords could then be cached on the RODC. The
    Allowed RODC Password Replication Group, the default entry of the list, is accepted:
    ANSSI-AD-067 checks its members. A domain in which neither Maester nor the pack's own
    search finds an RODC passes.

    The users, computers and groups come from Maester, and the RODCs from Maester and the pack's
    own search together. Maester does not collect msDS-RevealOnDemandGroup, so that search reads
    it, on the domain controller and with the TLS mode of Maester's connection, as the identity
    running Maester; the result names that identity and the RODCs that one of the two did not
    find.

    The test is skipped when the domain, its SID, the users, computers, groups or domain
    controller entries were not read, when no domain controller account is found, when the
    search fails, or when it finds nothing and one of these holds: an RODC was not returned by
    the search, returned an empty list, or has an entry that could not be resolved, or List
    Object mode is on, in which an RODC can be hidden. A finding still fails in that mode.

    Corresponds to the ANSSI Active Directory checkpoint vuln_rodc_reveal.

    .EXAMPLE
    Test-MtAnssiAdRodcRevealList

    Returns $true when no RODC may cache a privileged account, $false when one may, and $null
    when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.066.md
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
    $adState = Get-MtADDomainState -Categories (
        @('Domain') + $categories + 'Configuration')
    $reason = Get-MtAnssiAdRodcStateReason -State $adState -Name $categories
    if ($reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $reason
        return $null
    }

    $read = Read-MtAnssiAdRodcList -State $adState -Attribute 'msDS-RevealOnDemandGroup'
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

    $lookup = Get-MtAnssiAdSidByDn -User $adState.Users -Computer $adState.Computers `
        -Group $adState.Groups
    $risks = @(Get-MtAnssiAdRodcRevealRisk -Controller $rodcs -Row $read.Row -Lookup $lookup `
            -DomainSid ([string]$adState.Domain.DomainSID.Value))
    return Write-MtAnssiAdRevealVerdict -Controller $risks -ReadNote $note -Gap $listObject.Gap
}
