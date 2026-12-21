function Test-MtAnssiAdRodcDeniedGroupMember {
    <#
    .SYNOPSIS
    ANSSI-AD-068: The Denied RODC Password Replication Group should retain its default members.

    .DESCRIPTION
    Fails when the Denied RODC Password Replication Group (the domain SID followed by 572) lacks
    one of the direct members ANSSI requires: Domain Controllers (516), Read-only Domain
    Controllers (521), Group Policy Creator Owners (520), Domain Admins (512), Cert Publishers
    (517), the krbtgt account (502), Schema Admins (518) and Enterprise Admins (519). Every
    read-only domain controller (RODC) refuses to cache the passwords of this group's members,
    so a missing member loses that protection.

    Maester does not collect group members, so the pack reads them itself, on the domain
    controller and with the TLS mode of Maester's connection, as the identity running Maester;
    the result names that identity. The group is found by its SID, and each member is judged by
    the SID the directory holds for it. Schema Admins and Enterprise Admins exist only in the
    forest root domain; in another domain, those of the root are required.

    The test is skipped when the domain or its SID was not read, when it finds no member missing
    but the SID of the forest root is not known, when the group
    cannot be read or is not found, and when the default members that seem missing could be among
    the members that could not be read (no SID, or not listed by the group to the identity). A
    group that shows no member fails when the same identity sees the members Users (545) lists.

    Corresponds to the ANSSI Active Directory checkpoint vuln_rodc_denied_group.

    .EXAMPLE
    Test-MtAnssiAdRodcDeniedGroupMember

    Returns $true when the group holds all its default members, $false when one is missing, and
    $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.068.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.068',
        Title = 'The Denied RODC Password Replication Group should retain its default members',
        Product = 'ad',
        Feature = 'domain-controllers',
        Area = 'privileged-access',
        ResourceType = 'Group',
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

    Write-Verbose 'Starting Test-MtAnssiAdRodcDeniedGroupMember'

    $adState = Get-MtADDomainState -Categories @('Domain', 'Trusts')
    $scope = Get-MtAnssiAdDeniedGroupScope -State $adState
    if ($scope.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $scope.Reason
        return $null
    }
    $read = Read-MtAnssiAdGroupMember -State $adState -Sid "$($scope.DomainSid)-572" `
        -Name 'the Denied RODC Password Replication Group (RID 572)' -VerifyEmpty
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }

    $fact = Get-MtAnssiAdDeniedGroupFact -Read $read -Scope $scope `
        -Evidence $adState.ProtocolEvidence
    return Write-MtAnssiAdDeniedGroupVerdict -Fact $fact -RootGap $scope.Gap `
        -ReadNote "$($fact.Note)$($read.Note)" -IsPartial:($read.Group.HiddenCount -gt 0)
}
